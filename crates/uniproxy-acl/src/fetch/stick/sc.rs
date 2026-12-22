//! The `sc_*` and `sc<n>_*` fetches: the entry tracked by counter `<n>`, read from its own table
//! or looked up in another one. `sc_<data>` takes the counter as its first argument; `sc<n>_<data>`
//! has it fixed in its name.

use super::{ArgSpec, FetchDef, change_value, counter_arg, index_arg, item_of, key, read_value, table_arg, tracked};
use crate::ctx::Ctx;
use crate::sample::{Arg, Kind, Sample};
use crate::stick::{Change, Entry, Item};

/// The counter and the table of a fetch: `fixed` is the counter of `sc<n>_*`, or `None` for
/// `sc_*`, whose counter is `args[0]`.
fn split(args: &[Arg], fixed: Option<u8>) -> Option<(u8, Option<&str>)> {
    match fixed {
        Some(ctr) => Some((ctr, table_arg(args, 0)?)),
        None => Some((counter_arg(args, 0)?, table_arg(args, 1)?)),
    }
}

fn read(ctx: &dyn Ctx, args: &[Arg], fixed: Option<u8>, name: &'static str) -> Option<Sample<'static>> {
    let (ctr, table) = split(args, fixed)?;
    let (item, div) = item_of(name);
    read_value(ctx, Entry::Tracked(ctr), table, item, div)
}

fn change(ctx: &dyn Ctx, args: &[Arg], fixed: Option<u8>, change: Change) -> Option<Sample<'static>> {
    let (ctr, table) = split(args, fixed)?;
    change_value(ctx, Entry::Tracked(ctr), table, change)
}

/// `sc_get_gpc`, `sc_get_gpt`, `sc_gpc_rate`: `(<index>,<ctr>[,<table>])`.
fn indexed(ctx: &dyn Ctx, args: &[Arg], name: &'static str) -> Option<Sample<'static>> {
    let index = index_arg(args)?;
    let (ctr, table) = split(args.get(1..)?, None)?;
    read_value(ctx, Entry::Tracked(ctr), table, Item::Data { name, index }, 1)
}

/// `sc_inc_gpc` and `sc_clr_gpc`: `(<index>,<ctr>[,<table>])`.
fn indexed_change(ctx: &dyn Ctx, args: &[Arg], change_at: fn(u32) -> Change) -> Option<Sample<'static>> {
    let index = index_arg(args)?;
    let (ctr, table) = split(args.get(1..)?, None)?;
    change_value(ctx, Entry::Tracked(ctr), table, change_at(index))
}

/// One read fetch per data name, in the four spellings HAProxy has: `sc_<d>(<ctr>[,<table>])`,
/// `sc0_<d>([<table>])`, `sc1_<d>([<table>])` and `sc2_<d>([<table>])`.
macro_rules! read_fetches {
    ($($d:ident),* $(,)?) => {
        pub(super) static READ: &[FetchDef] = &[
            $(
                FetchDef {
                    name: concat!("sc_", stringify!($d)),
                    args: ArgSpec::Some { min: 1, max: 2 },
                    out: Kind::Int,
                    f: |c, a| read(c, a, None, stringify!($d)),
                    each: None,
                },
                FetchDef {
                    name: concat!("sc0_", stringify!($d)),
                    args: ArgSpec::Some { min: 0, max: 1 },
                    out: Kind::Int,
                    f: |c, a| read(c, a, Some(0), stringify!($d)),
                    each: None,
                },
                FetchDef {
                    name: concat!("sc1_", stringify!($d)),
                    args: ArgSpec::Some { min: 0, max: 1 },
                    out: Kind::Int,
                    f: |c, a| read(c, a, Some(1), stringify!($d)),
                    each: None,
                },
                FetchDef {
                    name: concat!("sc2_", stringify!($d)),
                    args: ArgSpec::Some { min: 0, max: 1 },
                    out: Kind::Int,
                    f: |c, a| read(c, a, Some(2), stringify!($d)),
                    each: None,
                },
            )*
        ];
    };
}

read_fetches! {
    conn_cnt, conn_cur, conn_rate, sess_cnt, sess_rate, http_req_cnt, http_req_rate, http_err_cnt,
    http_err_rate, http_fail_cnt, http_fail_rate, bytes_in_rate, bytes_out_rate, glitch_cnt,
    glitch_rate, gpc0_rate, gpc1_rate, get_gpc0, get_gpc1, get_gpt0, kbytes_in, kbytes_out, trackers,
}

/// The same four spellings for the counter-changing fetches `inc_gpc0`, `clr_gpc1`, ...
macro_rules! change_fetches {
    ($($d:ident => $change:expr),* $(,)?) => {
        pub(super) static CHANGE: &[FetchDef] = &[
            $(
                FetchDef {
                    name: concat!("sc_", stringify!($d)),
                    args: ArgSpec::Some { min: 1, max: 2 },
                    out: Kind::Int,
                    f: |c, a| change(c, a, None, $change),
                    each: None,
                },
                FetchDef {
                    name: concat!("sc0_", stringify!($d)),
                    args: ArgSpec::Some { min: 0, max: 1 },
                    out: Kind::Int,
                    f: |c, a| change(c, a, Some(0), $change),
                    each: None,
                },
                FetchDef {
                    name: concat!("sc1_", stringify!($d)),
                    args: ArgSpec::Some { min: 0, max: 1 },
                    out: Kind::Int,
                    f: |c, a| change(c, a, Some(1), $change),
                    each: None,
                },
                FetchDef {
                    name: concat!("sc2_", stringify!($d)),
                    args: ArgSpec::Some { min: 0, max: 1 },
                    out: Kind::Int,
                    f: |c, a| change(c, a, Some(2), $change),
                    each: None,
                },
            )*
        ];
    };
}

change_fetches! {
    inc_gpc0 => Change::IncGpc { index: 0 },
    inc_gpc1 => Change::IncGpc { index: 1 },
    clr_gpc0 => Change::ClrGpc { index: 0 },
    clr_gpc1 => Change::ClrGpc { index: 1 },
}

/// The indexed spellings, which exist for `sc_` only.
pub(super) static INDEXED: &[FetchDef] = &[
    FetchDef {
        name: "sc_get_gpc",
        args: ArgSpec::Some { min: 2, max: 3 },
        out: Kind::Int,
        f: |c, a| indexed(c, a, "gpc"),
        each: None,
    },
    FetchDef {
        name: "sc_get_gpt",
        args: ArgSpec::Some { min: 2, max: 3 },
        out: Kind::Int,
        f: |c, a| indexed(c, a, "gpt"),
        each: None,
    },
    FetchDef {
        name: "sc_gpc_rate",
        args: ArgSpec::Some { min: 2, max: 3 },
        out: Kind::Int,
        f: |c, a| indexed(c, a, "gpc_rate"),
        each: None,
    },
    FetchDef {
        name: "sc_inc_gpc",
        args: ArgSpec::Some { min: 2, max: 3 },
        out: Kind::Int,
        f: |c, a| indexed_change(c, a, |index| Change::IncGpc { index }),
        each: None,
    },
    FetchDef {
        name: "sc_clr_gpc",
        args: ArgSpec::Some { min: 2, max: 3 },
        out: Kind::Int,
        f: |c, a| indexed_change(c, a, |index| Change::ClrGpc { index }),
        each: None,
    },
];

/// `sc_key`, `sc<n>_key`, `sc_tracked` and `sc<n>_tracked`. `sc_key` has no table argument.
pub(super) static KEYS: &[FetchDef] = &[
    FetchDef {
        name: "sc_key",
        args: ArgSpec::Some { min: 1, max: 1 },
        out: Kind::Str,
        f: |c, a| key(c, counter_arg(a, 0)?),
        each: None,
    },
    FetchDef { name: "sc0_key", args: ArgSpec::None, out: Kind::Str, f: |c, _| key(c, 0), each: None },
    FetchDef { name: "sc1_key", args: ArgSpec::None, out: Kind::Str, f: |c, _| key(c, 1), each: None },
    FetchDef { name: "sc2_key", args: ArgSpec::None, out: Kind::Str, f: |c, _| key(c, 2), each: None },
    FetchDef {
        name: "sc_tracked",
        args: ArgSpec::Some { min: 1, max: 2 },
        out: Kind::Bool,
        f: |c, a| tracked(c, counter_arg(a, 0)?, table_arg(a, 1)?),
        each: None,
    },
    FetchDef {
        name: "sc0_tracked",
        args: ArgSpec::Some { min: 0, max: 1 },
        out: Kind::Bool,
        f: |c, a| tracked(c, 0, table_arg(a, 0)?),
        each: None,
    },
    FetchDef {
        name: "sc1_tracked",
        args: ArgSpec::Some { min: 0, max: 1 },
        out: Kind::Bool,
        f: |c, a| tracked(c, 1, table_arg(a, 0)?),
        each: None,
    },
    FetchDef {
        name: "sc2_tracked",
        args: ArgSpec::Some { min: 0, max: 1 },
        out: Kind::Bool,
        f: |c, a| tracked(c, 2, table_arg(a, 0)?),
        each: None,
    },
];
