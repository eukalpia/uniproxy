//! Stick-table fetches (7.3.3): `sc_*`, `sc0_*` to `sc2_*`, `src_*`, `table_cnt` and `table_avl`.
//! They read through [`StickTables`]. The argument shapes follow HAProxy's keyword table in
//! `stick_table.c` (`smp_fetch_keywords`), so `sc0_get_gpc0` takes a table and `sc_get_gpc(...)`
//! takes an index and a counter, but there is no `sc0_get_gpc`.

mod sc;
mod src;

use super::{ArgSpec, FetchDef};
use crate::ctx::Ctx;
use crate::sample::{Arg, Kind, Sample};
use crate::stick::{Change, Entry, Found, Item};

/// The counter argument at `i`: `0` to `2`, as `track-sc0` to `track-sc2`.
fn counter_arg(args: &[Arg], i: usize) -> Option<u8> {
    match args.get(i)? {
        Arg::Int(c) => u8::try_from(*c).ok().filter(|c| *c < 3),
        _ => None,
    }
}

/// The optional table argument at `i`: `Some(None)` when it is absent, `None` when it is not a name.
fn table_arg(args: &[Arg], i: usize) -> Option<Option<&str>> {
    match args.get(i) {
        None => Some(None),
        Some(Arg::Str(s)) => Some(Some(s.as_str())),
        Some(_) => None,
    }
}

/// The mandatory table argument at `i`.
fn table_required(args: &[Arg], i: usize) -> Option<&str> {
    match args.get(i)? {
        Arg::Str(s) => Some(s.as_str()),
        _ => None,
    }
}

/// The general purpose index argument `args[0]`, which HAProxy limits to `0..100`.
fn index_arg(args: &[Arg]) -> Option<u32> {
    match args.first()? {
        Arg::Int(i) => u32::try_from(*i).ok().filter(|i| *i < 100),
        _ => None,
    }
}

/// HAProxy's outcome for a value fetch: a failed lookup fails, an absent entry reads as 0.
fn or_zero(found: Found) -> Option<Sample<'static>> {
    match found {
        Found::Fail => None,
        Found::Absent => Some(Sample::Int(0)),
        Found::Value(v) => Some(v),
    }
}

/// The item a fetch name reads, and the divisor of its value. `kbytes_in` is `bytes_in_cnt`
/// divided by 1024, and `get_gpc0` is element 0 of `gpc0`.
fn item_of(name: &'static str) -> (Item<'static>, i64) {
    let data = |name: &'static str| Item::Data { name, index: 0 };
    match name {
        "key" => (Item::Key, 1),
        "trackers" => (Item::Trackers, 1),
        "get_gpc0" => (data("gpc0"), 1),
        "get_gpc1" => (data("gpc1"), 1),
        "get_gpt0" => (data("gpt0"), 1),
        "kbytes_in" => (data("bytes_in_cnt"), 1024),
        "kbytes_out" => (data("bytes_out_cnt"), 1024),
        other => (data(other), 1),
    }
}

/// A stored value of an entry, divided by `div`.
fn read_value(ctx: &dyn Ctx, entry: Entry<'_>, table: Option<&str>, item: Item<'_>, div: i64) -> Option<Sample<'static>> {
    match or_zero(ctx.stick_tables()?.read(entry, table, item))? {
        Sample::Int(v) => Some(Sample::Int(v / div)),
        other => Some(other),
    }
}

/// The result of a change, with the same outcome rules as [`read_value`].
fn change_value(ctx: &dyn Ctx, entry: Entry<'_>, table: Option<&str>, change: Change) -> Option<Sample<'static>> {
    or_zero(ctx.stick_tables()?.change(entry, table, change))
}

/// `sc<n>_tracked` and `sc_tracked(<n>)`: whether counter `ctr` tracks an entry in `table`.
/// An entry that is missing from another table still counts as tracked, as in HAProxy.
fn tracked(ctx: &dyn Ctx, ctr: u8, table: Option<&str>) -> Option<Sample<'static>> {
    let found = ctx.stick_tables()?.read(Entry::Tracked(ctr), table, Item::Present);
    Some(Sample::Bool(!matches!(found, Found::Fail)))
}

/// `sc_key(<n>)` and `sc<n>_key`: the key of the tracked entry, in its table's key type.
fn key(ctx: &dyn Ctx, ctr: u8) -> Option<Sample<'static>> {
    match ctx.stick_tables()?.read(Entry::Tracked(ctr), None, Item::Key) {
        Found::Value(v) => Some(v),
        Found::Fail | Found::Absent => None,
    }
}

/// `table_cnt` and `table_avl`: entries in use, or free entries, of a table.
fn table_count(ctx: &dyn Ctx, args: &[Arg], free: bool) -> Option<Sample<'static>> {
    let name = table_required(args, 0)?;
    let (used, avail) = ctx.stick_tables()?.usage(Some(name))?;
    let n = if free { avail } else { used };
    Some(Sample::Int(i64::try_from(n).unwrap_or(i64::MAX)))
}

static TABLE: &[FetchDef] = &[
    FetchDef {
        name: "table_cnt",
        args: ArgSpec::Some { min: 1, max: 1 },
        out: Kind::Int,
        f: |c, a| table_count(c, a, false),
        each: None,
    },
    FetchDef {
        name: "table_avl",
        args: ArgSpec::Some { min: 1, max: 1 },
        out: Kind::Int,
        f: |c, a| table_count(c, a, true),
        each: None,
    },
];

/// Every stick fetch, for the fetch table in `fetch.rs`.
pub(super) fn tables() -> impl Iterator<Item = &'static FetchDef> {
    [sc::READ, sc::CHANGE, sc::INDEXED, sc::KEYS, src::READ, src::CHANGE, src::INDEXED, src::UPDT, TABLE]
        .into_iter()
        .flat_map(|t| t.iter())
}
