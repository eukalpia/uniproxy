//! The `src_*` fetches: the entry of the client's address in a table, which the table argument
//! names. There is no tracked counter, so a request without a source address fails.

use super::{ArgSpec, FetchDef, change_value, index_arg, item_of, read_value, table_required};
use crate::ctx::Ctx;
use crate::sample::{Arg, Kind, Sample};
use crate::stick::{Change, Entry, Found, Item};

/// The client's address as the key of the entry.
fn client(ctx: &dyn Ctx) -> Option<Sample<'static>> {
    Some(Sample::Ip(ctx.src()?.ip()))
}

fn read(ctx: &dyn Ctx, args: &[Arg], name: &'static str) -> Option<Sample<'static>> {
    let table = table_required(args, 0)?;
    let ip = client(ctx)?;
    let (item, div) = item_of(name);
    read_value(ctx, Entry::Key(&ip), Some(table), item, div)
}

/// `src_get_gpc`, `src_get_gpt`, `src_gpc_rate`: `(<index>,<table>)`.
fn indexed(ctx: &dyn Ctx, args: &[Arg], name: &'static str) -> Option<Sample<'static>> {
    let index = index_arg(args)?;
    let table = table_required(args.get(1..)?, 0)?;
    let ip = client(ctx)?;
    read_value(ctx, Entry::Key(&ip), Some(table), Item::Data { name, index }, 1)
}

/// `src_inc_gpc` and `src_clr_gpc`: `(<index>,<table>)`. The entry is created if it is missing.
fn indexed_change(ctx: &dyn Ctx, args: &[Arg], change_at: fn(u32) -> Change) -> Option<Sample<'static>> {
    let index = index_arg(args)?;
    let table = table_required(args.get(1..)?, 0)?;
    let ip = client(ctx)?;
    change_value(ctx, Entry::Key(&ip), Some(table), change_at(index))
}

/// The same change for a plain fetch `src_<d>(<table>)`, which creates the entry.
fn change(ctx: &dyn Ctx, args: &[Arg], change_at: Change) -> Option<Sample<'static>> {
    let table = table_required(args, 0)?;
    let ip = client(ctx)?;
    change_value(ctx, Entry::Key(&ip), Some(table), change_at)
}

/// `src_updt_conn_cnt(<table>)`: adds one to `conn_cnt` and returns it. A missing entry fails,
/// since the entry is created first and only a full table can lack it.
fn updt_conn_cnt(ctx: &dyn Ctx, args: &[Arg]) -> Option<Sample<'static>> {
    let table = table_required(args, 0)?;
    let ip = client(ctx)?;
    match ctx.stick_tables()?.change(Entry::Key(&ip), Some(table), Change::UpdtConnCnt) {
        Found::Value(v) => Some(v),
        Found::Fail | Found::Absent => None,
    }
}

/// One read fetch `src_<d>(<table>)` per data name.
macro_rules! read_fetches {
    ($($d:ident),* $(,)?) => {
        pub(super) static READ: &[FetchDef] = &[
            $(
                FetchDef {
                    name: concat!("src_", stringify!($d)),
                    args: ArgSpec::Some { min: 1, max: 1 },
                    out: Kind::Int,
                    f: |c, a| read(c, a, stringify!($d)),
                    each: None,
                },
            )*
        ];
    };
}

read_fetches! {
    conn_cnt, conn_cur, conn_rate, sess_cnt, sess_rate, http_req_cnt, http_req_rate, http_err_cnt,
    http_err_rate, http_fail_cnt, http_fail_rate, bytes_in_rate, bytes_out_rate, glitch_cnt,
    glitch_rate, gpc0_rate, gpc1_rate, get_gpc0, get_gpc1, get_gpt0, kbytes_in, kbytes_out,
}

/// `src_inc_gpc0`, `src_clr_gpc1`, ...: `(<table>)`.
macro_rules! change_fetches {
    ($($d:ident => $change:expr),* $(,)?) => {
        pub(super) static CHANGE: &[FetchDef] = &[
            $(
                FetchDef {
                    name: concat!("src_", stringify!($d)),
                    args: ArgSpec::Some { min: 1, max: 1 },
                    out: Kind::Int,
                    f: |c, a| change(c, a, $change),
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

pub(super) static INDEXED: &[FetchDef] = &[
    FetchDef {
        name: "src_get_gpc",
        args: ArgSpec::Some { min: 2, max: 2 },
        out: Kind::Int,
        f: |c, a| indexed(c, a, "gpc"),
        each: None,
    },
    FetchDef {
        name: "src_get_gpt",
        args: ArgSpec::Some { min: 2, max: 2 },
        out: Kind::Int,
        f: |c, a| indexed(c, a, "gpt"),
        each: None,
    },
    FetchDef {
        name: "src_gpc_rate",
        args: ArgSpec::Some { min: 2, max: 2 },
        out: Kind::Int,
        f: |c, a| indexed(c, a, "gpc_rate"),
        each: None,
    },
    FetchDef {
        name: "src_inc_gpc",
        args: ArgSpec::Some { min: 2, max: 2 },
        out: Kind::Int,
        f: |c, a| indexed_change(c, a, |index| Change::IncGpc { index }),
        each: None,
    },
    FetchDef {
        name: "src_clr_gpc",
        args: ArgSpec::Some { min: 2, max: 2 },
        out: Kind::Int,
        f: |c, a| indexed_change(c, a, |index| Change::ClrGpc { index }),
        each: None,
    },
];

pub(super) static UPDT: &[FetchDef] = &[FetchDef {
    name: "src_updt_conn_cnt",
    args: ArgSpec::Some { min: 1, max: 1 },
    out: Kind::Int,
    f: updt_conn_cnt,
    each: None,
}];
