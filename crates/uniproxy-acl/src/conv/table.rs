//! Stick-table converters (configuration.txt 7.3.1): `in_table` and `table_*`. The input sample is
//! the key, converted to the key type of the table named in the first argument. The converters
//! that take a general purpose index read it from the first argument and the table from the second.
//!
//! As in HAProxy's `sample_conv_table_*`, a key with no entry gives 0, except that `in_table`
//! gives false, and `table_expire` and `table_idle` give their default argument if there is one.
//! A missing table, or a table that does not store the data, fails the converter.

use super::{ConvDef, PrepEnv, Prepared, Scratch};
use crate::ctx::Ctx;
use crate::fetch::ArgSpec;
use crate::sample::{Arg, Kind, Sample};
use crate::stick::{Change, Entry, Found, Item};

/// Any input type: the key is converted to the table's key type.
const ANY_IN: &[Kind] = &[Kind::Bool, Kind::Int, Kind::Ip, Kind::Str, Kind::Bin];

fn table_name(p: &Prepared, i: usize) -> Option<&str> {
    match p.args.get(i)? {
        Arg::Str(s) => Some(s.as_str()),
        _ => None,
    }
}

/// The general purpose index argument, which HAProxy limits to `0..100`.
fn index_of(p: &Prepared, i: usize) -> Option<u32> {
    match p.args.get(i)? {
        Arg::Int(v) => u32::try_from(*v).ok().filter(|v| *v < 100),
        _ => None,
    }
}

/// HAProxy's outcome for a value: a failed lookup fails, an absent entry reads as 0.
fn outcome(found: Found, div: i64) -> Option<Sample<'static>> {
    match found {
        Found::Fail => None,
        Found::Absent => Some(Sample::Int(0)),
        Found::Value(Sample::Int(v)) => Some(Sample::Int(v / div)),
        Found::Value(v) => Some(v),
    }
}

/// Reads `item` of the entry of `key` in the table named at argument `table_at`.
fn read(key: &Sample<'_>, p: &Prepared, ctx: &dyn Ctx, table_at: usize, item: Item<'_>, div: i64) -> Option<Sample<'static>> {
    let table = table_name(p, table_at)?;
    outcome(ctx.stick_tables()?.read(Entry::Key(key), Some(table), item), div)
}

/// Changes the entry of `key`, which is created if it is missing.
fn change(key: &Sample<'_>, p: &Prepared, ctx: &dyn Ctx, table_at: usize, change: Change) -> Option<Sample<'static>> {
    let table = table_name(p, table_at)?;
    outcome(ctx.stick_tables()?.change(Entry::Key(key), Some(table), change), 1)
}

/// `expire` and `idle`: the time of the entry, or the default when there is no entry.
fn timed(key: &Sample<'_>, p: &Prepared, ctx: &dyn Ctx, item: Item<'_>) -> Option<Sample<'static>> {
    let table = table_name(p, 0)?;
    match ctx.stick_tables()?.read(Entry::Key(key), Some(table), item) {
        Found::Fail => None,
        Found::Absent => match p.args.get(1) {
            Some(Arg::Int(d)) => Some(Sample::Int(*d)),
            _ => None,
        },
        Found::Value(v) => Some(v),
    }
}

fn in_table(key: &Sample<'_>, p: &Prepared, ctx: &dyn Ctx) -> Option<Sample<'static>> {
    let table = table_name(p, 0)?;
    match ctx.stick_tables()?.read(Entry::Key(key), Some(table), Item::Present) {
        Found::Fail => None,
        Found::Absent => Some(Sample::Bool(false)),
        Found::Value(v) => Some(v),
    }
}

/// `in_table(<table>)`.
pub(super) fn c_in_table<'s>(s: Sample<'s>, p: &Prepared, ctx: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    in_table(&s, p, ctx)
}

/// One converter `table_<d>(<table>)` per data name, with the divisor of its value.
macro_rules! plain_convs {
    ($($d:ident = $data:literal / $div:literal),* $(,)?) => {
        &[ $(
            ConvDef {
                name: concat!("table_", stringify!($d)),
                args: ArgSpec::Some { min: 1, max: 1 },
                sig: "s",
                input: ANY_IN,
                out: Kind::Int,
                prep: None,
                f: |s, p, c, _| read(&s, p, c, 0, Item::Data { name: $data, index: 0 }, $div),
            },
        )* ]
    };
}

/// `table_<d>(<idx>,<table>)`: the general purpose element `idx`.
macro_rules! indexed_convs {
    ($($d:ident = $data:literal),* $(,)?) => {
        &[ $(
            ConvDef {
                name: concat!("table_", stringify!($d)),
                args: ArgSpec::Some { min: 2, max: 2 },
                sig: "is",
                input: ANY_IN,
                out: Kind::Int,
                prep: None,
                f: |s, p, c, _| {
                    let index = index_of(p, 0)?;
                    read(&s, p, c, 1, Item::Data { name: $data, index }, 1)
                },
            },
        )* ]
    };
}

/// `table_<op>_gpc<n>(<table>)` and `table_<op>_gpc(<idx>,<table>)`: the change of a counter.
fn change_conv<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, table_at: usize, change_at: fn(u32) -> Change) -> Option<Sample<'s>> {
    let index = if table_at == 1 { index_of(p, 0)? } else { 0 };
    change(&s, p, c, table_at, change_at(index))
}

static PLAIN: &[ConvDef] = plain_convs! {
    bytes_in_rate = "bytes_in_rate" / 1,
    bytes_out_rate = "bytes_out_rate" / 1,
    conn_cnt = "conn_cnt" / 1,
    conn_cur = "conn_cur" / 1,
    conn_rate = "conn_rate" / 1,
    gpc0 = "gpc0" / 1,
    gpc1 = "gpc1" / 1,
    gpt0 = "gpt0" / 1,
    gpc0_rate = "gpc0_rate" / 1,
    gpc1_rate = "gpc1_rate" / 1,
    glitch_cnt = "glitch_cnt" / 1,
    glitch_rate = "glitch_rate" / 1,
    http_err_cnt = "http_err_cnt" / 1,
    http_err_rate = "http_err_rate" / 1,
    http_fail_cnt = "http_fail_cnt" / 1,
    http_fail_rate = "http_fail_rate" / 1,
    http_req_cnt = "http_req_cnt" / 1,
    http_req_rate = "http_req_rate" / 1,
    kbytes_in = "bytes_in_cnt" / 1024,
    kbytes_out = "bytes_out_cnt" / 1024,
    server_id = "server_id" / 1,
    sess_cnt = "sess_cnt" / 1,
    sess_rate = "sess_rate" / 1,
};

static INDEXED: &[ConvDef] = indexed_convs! {
    gpc = "gpc",
    gpt = "gpt",
    gpc_rate = "gpc_rate",
};

static CHANGES: &[ConvDef] = &[
    ConvDef {
        name: "table_clr_gpc0",
        args: ArgSpec::Some { min: 1, max: 1 },
        sig: "s",
        input: ANY_IN,
        out: Kind::Int,
        prep: None,
        f: |s, p, c, _| change_conv(s, p, c, 0, |_| Change::ClrGpc { index: 0 }),
    },
    ConvDef {
        name: "table_clr_gpc1",
        args: ArgSpec::Some { min: 1, max: 1 },
        sig: "s",
        input: ANY_IN,
        out: Kind::Int,
        prep: None,
        f: |s, p, c, _| change_conv(s, p, c, 0, |_| Change::ClrGpc { index: 1 }),
    },
    ConvDef {
        name: "table_inc_gpc0",
        args: ArgSpec::Some { min: 1, max: 1 },
        sig: "s",
        input: ANY_IN,
        out: Kind::Int,
        prep: None,
        f: |s, p, c, _| change_conv(s, p, c, 0, |_| Change::IncGpc { index: 0 }),
    },
    ConvDef {
        name: "table_inc_gpc1",
        args: ArgSpec::Some { min: 1, max: 1 },
        sig: "s",
        input: ANY_IN,
        out: Kind::Int,
        prep: None,
        f: |s, p, c, _| change_conv(s, p, c, 0, |_| Change::IncGpc { index: 1 }),
    },
    ConvDef {
        name: "table_clr_gpc",
        args: ArgSpec::Some { min: 2, max: 2 },
        sig: "is",
        input: ANY_IN,
        out: Kind::Int,
        prep: None,
        f: |s, p, c, _| change_conv(s, p, c, 1, |index| Change::ClrGpc { index }),
    },
    ConvDef {
        name: "table_inc_gpc",
        args: ArgSpec::Some { min: 2, max: 2 },
        sig: "is",
        input: ANY_IN,
        out: Kind::Int,
        prep: None,
        f: |s, p, c, _| change_conv(s, p, c, 1, |index| Change::IncGpc { index }),
    },
];

static OTHER: &[ConvDef] = &[
    ConvDef {
        name: "in_table",
        args: ArgSpec::Some { min: 1, max: 1 },
        sig: "s",
        input: ANY_IN,
        out: Kind::Bool,
        prep: None,
        f: c_in_table,
    },
    ConvDef {
        name: "table_expire",
        args: ArgSpec::Some { min: 1, max: 2 },
        sig: "si",
        input: ANY_IN,
        out: Kind::Int,
        prep: None,
        f: |s, p, c, _| timed(&s, p, c, Item::Expire),
    },
    ConvDef {
        name: "table_idle",
        args: ArgSpec::Some { min: 1, max: 2 },
        sig: "si",
        input: ANY_IN,
        out: Kind::Int,
        prep: None,
        f: |s, p, c, _| timed(&s, p, c, Item::Idle),
    },
    ConvDef {
        name: "table_trackers",
        args: ArgSpec::Some { min: 1, max: 1 },
        sig: "s",
        input: ANY_IN,
        out: Kind::Int,
        prep: None,
        f: |s, p, c, _| read(&s, p, c, 0, Item::Trackers, 1),
    },
];

/// Checks the arguments of `def`, if it is a stick converter: the table and the index.
pub(super) fn check(def: &'static ConvDef, args: &[Arg], env: &PrepEnv) -> Result<(), String> {
    if !tables().any(|d| std::ptr::eq(d, def)) {
        return Ok(());
    }
    let table = match (def.sig, args) {
        ("is", [Arg::Int(0..=99), table]) => table,
        ("is", _) => return Err(format!("'{}': the index must be 0 to 99", def.name)),
        (_, args) => &args[0],
    };
    match table {
        Arg::Str(name) => env.check_table(name),
        _ => Err(format!("'{}': the table must be a name", def.name)),
    }
}

/// Whether the first argument of the converter `name` is a stick table, and has to be there.
pub(crate) fn takes_table(name: &str) -> bool {
    tables().any(|def| def.name == name && def.sig.starts_with('s') && matches!(def.args, ArgSpec::Some { min: 1.., .. }))
}

/// Every stick converter, for the converter table in `conv.rs`.
pub(super) fn tables() -> impl Iterator<Item = &'static ConvDef> {
    [PLAIN, INDEXED, CHANGES, OTHER].into_iter().flat_map(|t| t.iter())
}
