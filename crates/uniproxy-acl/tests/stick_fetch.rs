//! Stick fetches (`sc_*`, `sc<n>_*`, `src_*`, `table_cnt`, `table_avl`) over an in-memory table
//! set. Each case pins one outcome of `reference/haproxy/src/stick_table.c`: no tracked entry or
//! no such table fails, an absent entry reads 0, a data type the table does not store fails.

use crate::fetch_common;
use crate::stick;

use fetch_common::{i, run, s};
use stick::Fake;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::sample::Sample;

fn tables() -> Fake {
    Fake::default()
        .with_table("ip4", false, &["conn_cnt", "conn_cur", "gpc0", "gpc1", "gpc", "gpc_rate", "bytes_in_cnt"], 2)
        .with_table("ip4b", false, &["conn_cnt"], 5)
        .with_table("strs", true, &["conn_cnt", "gpc0"], 10)
}

fn int(v: i64) -> Option<Sample<'static>> {
    Some(Sample::Int(v))
}

#[test]
fn tracked_counter_reads_its_value() {
    let f = tables();
    f.put("ip4", "10.0.0.1", &[("conn_cnt", 5)]);
    f.track(0, "ip4", "10.0.0.1");
    let ctx = f.ctx();
    assert_eq!(run("sc_conn_cnt", &ctx, &[i(0)]).map(Sample::into_owned), int(5));
    assert_eq!(run("sc0_conn_cnt", &ctx, &[]).map(Sample::into_owned), int(5));
}

#[test]
fn nothing_tracked_fails() {
    let ctx = tables().ctx();
    assert_eq!(run("sc_conn_cnt", &ctx, &[i(0)]), None);
    assert_eq!(run("sc1_conn_cnt", &ctx, &[]), None);
}

#[test]
fn counter_index_out_of_range_fails() {
    let f = tables();
    f.track(0, "ip4", "10.0.0.1");
    let ctx = f.ctx();
    assert_eq!(run("sc_conn_cnt", &ctx, &[i(3)]), None);
    assert_eq!(run("sc_conn_cnt", &ctx, &[i(100)]), None);
    assert_eq!(run("sc_conn_cnt", &ctx, &[i(-1)]), None);
}

#[test]
fn tracked_entry_missing_from_its_table_reads_zero() {
    let f = tables();
    f.track(0, "ip4", "10.0.0.9");
    assert_eq!(run("sc0_conn_cnt", &f.ctx(), &[]).map(Sample::into_owned), int(0));
}

#[test]
fn other_table_without_the_entry_reads_zero_and_other_key_kind_fails() {
    let f = tables();
    f.put("ip4", "10.0.0.1", &[("conn_cnt", 5)]);
    f.track(0, "ip4", "10.0.0.1");
    let ctx = f.ctx();
    assert_eq!(run("sc_conn_cnt", &ctx, &[i(0), s("ip4b")]).map(Sample::into_owned), int(0));
    assert_eq!(run("sc_conn_cnt", &ctx, &[i(0), s("strs")]), None);
    assert_eq!(run("sc_conn_cnt", &ctx, &[i(0), s("nosuch")]), None);
}

#[test]
fn data_the_table_does_not_store_fails() {
    let f = tables();
    f.put("strs", "abc", &[("conn_cnt", 2)]);
    f.track(0, "strs", "abc");
    let ctx = f.ctx();
    assert_eq!(run("sc0_conn_cur", &ctx, &[]), None);
    assert_eq!(run("sc0_conn_cnt", &ctx, &[]).map(Sample::into_owned), int(2));
}

#[test]
fn indexed_gpc_checks_the_index() {
    let f = tables();
    f.put("ip4", "10.0.0.1", &[("gpc", 4), ("gpc0", 4)]);
    f.track(0, "ip4", "10.0.0.1");
    let ctx = f.ctx();
    assert_eq!(run("sc_get_gpc", &ctx, &[i(0), i(0)]).map(Sample::into_owned), int(4));
    assert_eq!(run("sc_get_gpc", &ctx, &[i(100), i(0)]), None);
    assert_eq!(run("sc_get_gpc", &ctx, &[i(2), i(0)]), None);
    assert_eq!(run("sc_inc_gpc", &ctx, &[i(0), i(0)]).map(Sample::into_owned), int(5));
    assert_eq!(run("sc_clr_gpc", &ctx, &[i(0), i(0)]).map(Sample::into_owned), int(5));
    assert_eq!(run("sc0_get_gpc0", &ctx, &[]).map(Sample::into_owned), int(0));
}

#[test]
fn inc_gpc_on_a_table_without_the_counter_gives_zero() {
    let f = tables();
    f.put("strs", "abc", &[]);
    f.track(0, "strs", "abc");
    assert_eq!(run("sc_inc_gpc1", &f.ctx(), &[i(0)]).map(Sample::into_owned), int(0));
}

#[test]
fn inc_and_clr_return_the_counter_and_reset_it() {
    let f = tables();
    f.put("strs", "abc", &[("gpc0", 0)]);
    f.track(0, "strs", "abc");
    let ctx = f.ctx();
    assert_eq!(run("sc_inc_gpc0", &ctx, &[i(0)]).map(Sample::into_owned), int(1));
    assert_eq!(run("sc0_inc_gpc0", &ctx, &[]).map(Sample::into_owned), int(2));
    assert_eq!(run("sc_clr_gpc0", &ctx, &[i(0)]).map(Sample::into_owned), int(2));
    assert_eq!(run("sc0_get_gpc0", &ctx, &[]).map(Sample::into_owned), int(0));
    assert_eq!(run("sc_clr_gpc1", &ctx, &[i(0)]), None);
}

#[test]
fn key_and_tracked_describe_the_tracked_entry() {
    let f = tables();
    let ctx = f.ctx();
    assert_eq!(run("sc_tracked", &ctx, &[i(0)]).map(Sample::into_owned), Some(Sample::Bool(false)));
    assert_eq!(run("sc_key", &ctx, &[i(0)]), None);

    f.put("ip4", "10.0.0.1", &[]);
    f.put("strs", "abc", &[]);
    f.track(0, "ip4", "10.0.0.1");
    f.track(1, "strs", "abc");
    let ctx = f.ctx();
    let ip = "10.0.0.1".parse().expect("ip");
    assert_eq!(run("sc_key", &ctx, &[i(0)]).map(Sample::into_owned), Some(Sample::Ip(ip)));
    assert_eq!(run("sc1_key", &ctx, &[]).map(Sample::into_owned), Some(Sample::Str("abc".as_bytes().to_vec().into())));
    assert_eq!(run("sc_tracked", &ctx, &[i(0)]).map(Sample::into_owned), Some(Sample::Bool(true)));
    // A tracked entry that another table lacks still counts as tracked.
    assert_eq!(run("sc_tracked", &ctx, &[i(0), s("ip4b")]).map(Sample::into_owned), Some(Sample::Bool(true)));
    assert_eq!(run("sc_tracked", &ctx, &[i(0), s("strs")]).map(Sample::into_owned), Some(Sample::Bool(false)));
}

#[test]
fn src_fetches_need_a_client_address_and_their_table() {
    let f = tables();
    let mut ctx: TestCtx = f.ctx();
    assert_eq!(run("src_conn_cnt", &ctx, &[s("ip4")]).map(Sample::into_owned), int(0));
    assert_eq!(run("src_conn_cnt", &ctx, &[]), None);
    ctx.src = None;
    assert_eq!(run("src_conn_cnt", &ctx, &[s("ip4")]), None);
}

#[test]
fn src_reads_the_client_entry_and_absent_reads_zero() {
    let f = tables();
    f.put("ip4", "192.0.2.1", &[("conn_cnt", 7)]);
    let ctx = f.ctx();
    assert_eq!(run("src_conn_cnt", &ctx, &[s("ip4")]).map(Sample::into_owned), int(7));
    assert_eq!(run("src_conn_cnt", &ctx, &[s("ip4b")]).map(Sample::into_owned), int(0));
}

#[test]
fn src_inc_creates_the_entry_and_fails_nothing_when_full() {
    let f = tables();
    let ctx = f.ctx();
    assert_eq!(run("src_inc_gpc0", &ctx, &[s("ip4")]).map(Sample::into_owned), int(1));
    assert_eq!(run("src_inc_gpc0", &ctx, &[s("ip4")]).map(Sample::into_owned), int(2));
    assert_eq!(run("src_inc_gpc", &ctx, &[i(0), s("ip4")]).map(Sample::into_owned), int(3));
    assert_eq!(run("src_clr_gpc", &ctx, &[i(0), s("ip4")]).map(Sample::into_owned), int(3));
    assert_eq!(run("src_get_gpc", &ctx, &[i(0), s("ip4")]).map(Sample::into_owned), int(0));

    // The table has two entries (the client's and one more): a new client cannot be created.
    f.put("ip4", "10.0.0.7", &[]);
    let mut ctx: TestCtx = f.ctx();
    ctx.src = Some("10.0.0.8:1".parse().expect("addr"));
    assert_eq!(run("src_inc_gpc0", &ctx, &[s("ip4")]).map(Sample::into_owned), int(0));
}

#[test]
fn src_updt_conn_cnt_fails_when_the_entry_cannot_be_made_or_stored() {
    let f = tables().with_table("nocnt", false, &["gpc0"], 5);
    let ctx = f.ctx();
    assert_eq!(run("src_updt_conn_cnt", &ctx, &[s("nocnt")]), None);
    assert_eq!(run("src_updt_conn_cnt", &ctx, &[s("ip4")]).map(Sample::into_owned), int(1));
    assert_eq!(run("src_updt_conn_cnt", &ctx, &[s("ip4")]).map(Sample::into_owned), int(2));
}

#[test]
fn table_cnt_and_avl_count_entries() {
    let f = tables();
    f.put("ip4", "10.0.0.1", &[]);
    f.put("ip4", "10.0.0.2", &[]);
    let ctx = f.ctx();
    assert_eq!(run("table_cnt", &ctx, &[s("ip4")]).map(Sample::into_owned), int(2));
    assert_eq!(run("table_avl", &ctx, &[s("ip4")]).map(Sample::into_owned), int(0));
    assert_eq!(run("table_avl", &ctx, &[s("strs")]).map(Sample::into_owned), int(10));
    assert_eq!(run("table_cnt", &ctx, &[s("nosuch")]), None);
    assert_eq!(run("table_cnt", &ctx, &[]), None);
}

#[test]
fn stored_values_read_through_every_spelling() {
    let f = Fake::default().with_table(
        "all",
        false,
        &["glitch_cnt", "glitch_rate", "bytes_in_cnt", "gpt0", "gpt", "gpc0_rate"],
        8,
    );
    f.put(
        "all",
        "192.0.2.1",
        &[("glitch_cnt", 3), ("glitch_rate", 4), ("bytes_in_cnt", 2048), ("gpt0", 6), ("gpt", 7), ("gpc0_rate", 9)],
    );
    f.track(0, "all", "192.0.2.1");
    let ctx = f.ctx();
    assert_eq!(run("sc0_glitch_cnt", &ctx, &[]).map(Sample::into_owned), int(3));
    assert_eq!(run("sc2_glitch_rate", &ctx, &[]), None, "nothing is tracked in counter 2");
    assert_eq!(run("sc_glitch_rate", &ctx, &[i(0)]).map(Sample::into_owned), int(4));
    assert_eq!(run("sc0_kbytes_in", &ctx, &[]).map(Sample::into_owned), int(2), "kbytes are bytes / 1024");
    assert_eq!(run("src_kbytes_in", &ctx, &[s("all")]).map(Sample::into_owned), int(2));
    assert_eq!(run("sc_get_gpt0", &ctx, &[i(0)]).map(Sample::into_owned), int(6));
    assert_eq!(run("sc_get_gpt", &ctx, &[i(1), i(0)]).map(Sample::into_owned), int(7));
    assert_eq!(run("sc_gpc0_rate", &ctx, &[i(0)]).map(Sample::into_owned), int(9));
    assert_eq!(run("sc_trackers", &ctx, &[i(0)]).map(Sample::into_owned), int(0));
    assert_eq!(run("src_get_gpc", &ctx, &[i(0), s("all")]), None, "this table does not store gpc");
}
