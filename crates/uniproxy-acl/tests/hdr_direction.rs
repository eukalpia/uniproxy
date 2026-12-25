//! `hdr` follows the direction of the rule that runs it (configuration.txt 7.3.6: "This is
//! equivalent to req.hdr() when used on requests, and to res.hdr() when used on responses"). The
//! `hdr_*` fetches stay on the request headers, as the manual says for the ACL keywords.

use crate::fetch_common::{run, s, text};
use uniproxy_acl::ctx::TestCtx;

fn ctx(response: bool) -> TestCtx {
    let mut c = TestCtx::get("/").header("X-A", "from-request");
    c.res_headers.push((b"X-A".to_vec(), b"from-response".to_vec()));
    c.response = response;
    c
}

#[test]
fn hdr_reads_the_response_in_a_response_rule() {
    assert_eq!(text(run("hdr", &ctx(false), &[s("X-A")])).as_deref(), Some("from-request"));
    assert_eq!(text(run("hdr", &ctx(true), &[s("X-A")])).as_deref(), Some("from-response"));
}

#[test]
fn fhdr_follows_the_direction_too() {
    assert_eq!(text(run("fhdr", &ctx(true), &[s("X-A")])).as_deref(), Some("from-response"));
    assert_eq!(text(run("fhdr", &ctx(false), &[s("X-A")])).as_deref(), Some("from-request"));
}

#[test]
fn the_explicit_directions_do_not_change() {
    assert_eq!(text(run("req.hdr", &ctx(true), &[s("X-A")])).as_deref(), Some("from-request"));
    assert_eq!(text(run("res.hdr", &ctx(false), &[s("X-A")])).as_deref(), Some("from-response"));
}

#[test]
fn hdr_val_and_hdr_cnt_stay_on_the_request() {
    assert_eq!(run("hdr_cnt", &ctx(true), &[s("X-A")]).map(|v| format!("{v:?}")).as_deref(), Some("Int(1)"));
    let mut c = ctx(true);
    c.res_headers.push((b"X-A".to_vec(), b"5".to_vec()));
    assert_eq!(run("hdr_val", &c, &[s("X-A")]).map(|v| format!("{v:?}")), None);
}
