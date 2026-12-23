//! Stick converters (`in_table`, `table_*`) over an in-memory table set. The input sample is the
//! key. A key with no entry gives 0 (false for `in_table`); a key that does not convert, a missing
//! table, or data the table does not store fail the converter.

use crate::stick;

use stick::Fake;
use uniproxy_acl::conv::{self, PrepEnv, Scratch};
use uniproxy_acl::ctx::{Ctx, TestCtx};
use uniproxy_acl::sample::{Arg, Sample};

fn s(v: &str) -> Arg {
    Arg::Str(v.to_string())
}

fn i(v: i64) -> Arg {
    Arg::Int(v)
}

/// Runs converter `name` with `args` on `input`.
fn conv(name: &str, args: &[Arg], input: Sample<'static>, ctx: &TestCtx) -> Option<Sample<'static>> {
    let def = conv::lookup(name).unwrap_or_else(|| panic!("converter `{name}` is not in the table"));
    let prep = conv::prepare(def, args, &PrepEnv::default()).expect("prepare");
    let c: &dyn Ctx = ctx;
    (def.f)(input, &prep, c, &mut Scratch::default()).map(Sample::into_owned)
}

fn tables() -> Fake {
    Fake::default()
        .with_table("ip4", false, &["conn_cnt", "gpc0"], 4)
        .with_table("strs", true, &["conn_cnt", "gpc0"], 10)
}

fn ip(text: &str) -> Sample<'static> {
    Sample::Ip(text.parse().expect("ip"))
}

fn text(v: &str) -> Sample<'static> {
    Sample::Str(v.as_bytes().to_vec().into())
}

#[test]
fn in_table_reports_presence() {
    let f = tables();
    f.put("ip4", "10.0.0.1", &[]);
    let ctx = f.ctx();
    assert_eq!(conv("in_table", &[s("ip4")], ip("10.0.0.1"), &ctx), Some(Sample::Bool(true)));
    assert_eq!(conv("in_table", &[s("ip4")], ip("10.0.0.2"), &ctx), Some(Sample::Bool(false)));
    assert_eq!(conv("in_table", &[s("nosuch")], ip("10.0.0.1"), &ctx), None);
}

#[test]
fn key_is_converted_to_the_table_key_type() {
    let f = tables();
    f.put("ip4", "10.0.0.1", &[("conn_cnt", 9)]);
    let ctx = f.ctx();
    // A string that is an address is a key of an ip table.
    assert_eq!(conv("table_conn_cnt", &[s("ip4")], text("10.0.0.1"), &ctx), Some(Sample::Int(9)));
    // A string that is not an address has no entry: 0, not a failure.
    assert_eq!(conv("table_conn_cnt", &[s("ip4")], text("abc"), &ctx), Some(Sample::Int(0)));
    // An integer in a string table cannot be the key: no entry.
    assert_eq!(conv("table_conn_cnt", &[s("strs")], Sample::Int(5), &ctx), Some(Sample::Int(0)));
}

#[test]
fn absent_entry_gives_zero_and_missing_table_fails() {
    let f = tables();
    let ctx = f.ctx();
    assert_eq!(conv("table_gpc0", &[s("strs")], text("abc"), &ctx), Some(Sample::Int(0)));
    assert_eq!(conv("table_gpc0", &[s("nosuch")], text("abc"), &ctx), None);
    assert_eq!(conv("table_server_id", &[s("strs")], text("abc"), &ctx), Some(Sample::Int(0)));
}

#[test]
fn stored_key_with_unstored_data_fails() {
    let f = tables();
    f.put("strs", "abc", &[("gpc0", 3)]);
    let ctx = f.ctx();
    assert_eq!(conv("table_server_id", &[s("strs")], text("abc"), &ctx), None);
    assert_eq!(conv("table_gpc0", &[s("strs")], text("abc"), &ctx), Some(Sample::Int(3)));
}

#[test]
fn indexed_and_changing_converters() {
    let f = tables();
    let ctx = f.ctx();
    // inc_gpc creates the entry, as HAProxy's converter does, and returns the new value.
    assert_eq!(conv("table_inc_gpc0", &[s("strs")], text("new"), &ctx), Some(Sample::Int(1)));
    assert_eq!(conv("table_inc_gpc", &[i(0), s("strs")], text("new"), &ctx), Some(Sample::Int(2)));
    // gpc(1) is not stored by this table.
    assert_eq!(conv("table_gpc", &[i(1), s("strs")], text("new"), &ctx), None);
    // clr_gpc returns the previous value and resets it.
    assert_eq!(conv("table_clr_gpc0", &[s("strs")], text("new"), &ctx), Some(Sample::Int(2)));
    assert_eq!(conv("table_gpc0", &[s("strs")], text("new"), &ctx), Some(Sample::Int(0)));
    assert_eq!(conv("table_clr_gpc1", &[s("strs")], text("new"), &ctx), None);
}

#[test]
fn expire_and_idle_give_their_default_when_the_key_is_absent() {
    let f = tables();
    let ctx = f.ctx();
    assert_eq!(conv("table_expire", &[s("strs"), i(42)], text("abc"), &ctx), Some(Sample::Int(42)));
    assert_eq!(conv("table_idle", &[s("strs"), i(7)], text("abc"), &ctx), Some(Sample::Int(7)));
    assert_eq!(conv("table_expire", &[s("strs")], text("abc"), &ctx), None);
}
