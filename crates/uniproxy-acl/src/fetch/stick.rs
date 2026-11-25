//! Stick counter fetches (7.3.3): `sc_<data>(<ctr>[,<table>])` and `sc0_<data>([<table>])`
//! .. `sc2_<data>`, read from the entries tracked by `track-sc*` through `Ctx::sc_value`.

use super::{ArgSpec, FetchDef};
use crate::ctx::Ctx;
use crate::sample::{Arg, Kind, Sample};

fn table_arg(args: &[Arg], i: usize) -> Option<Option<&str>> {
    match args.get(i) {
        None => Some(None),
        Some(Arg::Str(s)) => Some(Some(s.as_str())),
        Some(_) => None,
    }
}

/// HAProxy data name → (stick data name, divisor).
fn data(name: &str) -> (&str, i64) {
    match name {
        "get_gpc0" => ("gpc0", 1),
        "get_gpc1" => ("gpc1", 1),
        "get_gpt0" => ("gpt0", 1),
        "kbytes_in" => ("bytes_in_cnt", 1024),
        "kbytes_out" => ("bytes_out_cnt", 1024),
        other => (other, 1),
    }
}

fn value<'c>(ctx: &'c dyn Ctx, counter: u8, name: &str, table: Option<&str>) -> Option<Sample<'c>> {
    let (n, div) = data(name);
    ctx.sc_value(counter, n, table).map(|v| Sample::Int(v / div))
}

macro_rules! sc_fetches {
    ($($data:ident),* $(,)?) => {
        pub(super) static TABLE: &[FetchDef] = &[
            $(
                FetchDef {
                    name: concat!("sc_", stringify!($data)),
                    args: ArgSpec::Some { min: 1, max: 2 },
                    out: Kind::Int,
                    f: |ctx, args| {
                        let Some(Arg::Int(c)) = args.first() else { return None };
                        let c = u8::try_from(*c).ok().filter(|c| *c < 3)?;
                        value(ctx, c, stringify!($data), table_arg(args, 1)?)
                    },
                    each: None,
                },
                FetchDef {
                    name: concat!("sc0_", stringify!($data)),
                    args: ArgSpec::Some { min: 0, max: 1 },
                    out: Kind::Int,
                    f: |ctx, args| value(ctx, 0, stringify!($data), table_arg(args, 0)?),
                    each: None,
                },
                FetchDef {
                    name: concat!("sc1_", stringify!($data)),
                    args: ArgSpec::Some { min: 0, max: 1 },
                    out: Kind::Int,
                    f: |ctx, args| value(ctx, 1, stringify!($data), table_arg(args, 0)?),
                    each: None,
                },
                FetchDef {
                    name: concat!("sc2_", stringify!($data)),
                    args: ArgSpec::Some { min: 0, max: 1 },
                    out: Kind::Int,
                    f: |ctx, args| value(ctx, 2, stringify!($data), table_arg(args, 0)?),
                    each: None,
                },
            )*
        ];
    };
}

sc_fetches! {
    conn_cnt, conn_cur, conn_rate, sess_cnt, sess_rate, http_req_cnt, http_req_rate, http_err_cnt,
    http_err_rate, http_fail_cnt, http_fail_rate, bytes_in_rate, bytes_out_rate, gpc0_rate,
    gpc1_rate, glitch_cnt, glitch_rate, get_gpc0, get_gpc1, get_gpt0, kbytes_in, kbytes_out,
}
