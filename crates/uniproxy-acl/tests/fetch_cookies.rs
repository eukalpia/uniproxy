//! `req.cook`, `res.cook` and their count / value / names variants (HAProxy 7.3.6).
//!
//! Rules under test:
//! - Request: every `;`-separated pair of every `Cookie` header is a cookie; OWS around
//!   name and value is ignored; pairs without `=` and with an empty name are not cookies.
//! - Names are case-sensitive. A named lookup returns the last match; no name returns the
//!   first cookie. Values are returned raw (quotes are not removed).
//! - Response: only the first `;`-segment of each `Set-Cookie` line is a cookie; the
//!   attributes (`Path=`, `Max-Age=`, ...) are not.

use crate::fetch_common;

use fetch_common::{def, i, int, run, s, text};
use uniproxy_acl::ctx::TestCtx;

fn jar() -> TestCtx {
    TestCtx::get("/").header(
        "Cookie",
        "a=1; b = 2 ;a=3;  c=x=y;  flag; =noname; quoted=\"q v\"; empty=",
    )
}

#[test]
fn named_lookup_returns_last_match() {
    assert_eq!(
        text(run("req.cook", &jar(), &[s("a")])).as_deref(),
        Some("3")
    );
}

#[test]
fn unnamed_lookup_returns_first_cookie() {
    assert_eq!(text(run("req.cook", &jar(), &[])).as_deref(), Some("1"));
    assert_eq!(text(run("cook", &jar(), &[])).as_deref(), Some("1"));
}

#[test]
fn ows_is_ignored_around_name_and_value() {
    assert_eq!(
        text(run("req.cook", &jar(), &[s("b")])).as_deref(),
        Some("2")
    );
}

#[test]
fn value_keeps_inner_equals_signs() {
    assert_eq!(
        text(run("req.cook", &jar(), &[s("c")])).as_deref(),
        Some("x=y")
    );
}

#[test]
fn quoted_values_are_returned_raw() {
    assert_eq!(
        text(run("req.cook", &jar(), &[s("quoted")])).as_deref(),
        Some("\"q v\"")
    );
}

#[test]
fn empty_value_is_present_not_missing() {
    assert_eq!(
        text(run("req.cook", &jar(), &[s("empty")])).as_deref(),
        Some("")
    );
}

#[test]
fn pairs_without_equals_and_with_empty_name_are_not_cookies() {
    assert!(run("req.cook", &jar(), &[s("flag")]).is_none());
    assert!(run("req.cook", &jar(), &[s("")]).is_none());
    assert_eq!(int(run("req.cook_cnt", &jar(), &[])), Some(6));
}

#[test]
fn names_are_case_sensitive() {
    assert!(run("req.cook", &jar(), &[s("A")]).is_none());
}

#[test]
fn cook_cnt_counts_matches_or_all_cookies() {
    assert_eq!(int(run("req.cook_cnt", &jar(), &[s("a")])), Some(2));
    assert_eq!(int(run("cook_cnt", &jar(), &[s("zz")])), Some(0));
}

#[test]
fn cook_val_converts_last_match_to_integer() {
    assert_eq!(int(run("req.cook_val", &jar(), &[s("a")])), Some(3));
    assert_eq!(int(run("req.cook_val", &jar(), &[s("b")])), Some(2));
    assert_eq!(int(run("req.cook_val", &jar(), &[s("c")])), None);
    assert_eq!(int(run("cook_val", &jar(), &[])), Some(1));
}

#[test]
fn cookies_across_several_cookie_headers_are_one_jar() {
    let c = TestCtx::get("/")
        .header("Cookie", "x=1")
        .header("Cookie", "x=2; y=9");
    assert_eq!(text(run("req.cook", &c, &[s("x")])).as_deref(), Some("2"));
    assert_eq!(text(run("req.cook", &c, &[])).as_deref(), Some("1"));
    assert_eq!(int(run("req.cook_cnt", &c, &[])), Some(3));
}

#[test]
fn cook_names_lists_names_with_delimiter() {
    assert_eq!(
        text(run("req.cook_names", &jar(), &[])).as_deref(),
        Some("a,b,a,c,quoted,empty")
    );
    assert_eq!(
        text(run("req.cook_names", &jar(), &[s(";")])).as_deref(),
        Some("a;b;a;c;quoted;empty")
    );
}

#[test]
fn request_fetches_ignore_set_cookie() {
    let mut c = TestCtx::default();
    c.res_headers
        .push((b"Set-Cookie".to_vec(), b"sid=1".to_vec()));
    assert!(run("req.cook", &c, &[s("sid")]).is_none());
    assert_eq!(int(run("req.cook_cnt", &c, &[])), Some(0));
}

fn response() -> TestCtx {
    let mut c = TestCtx::default();
    for v in ["sid=abc; Path=/; HttpOnly", "sid=def; Max-Age=3", "Path=/x"] {
        c.res_headers
            .push((b"Set-Cookie".to_vec(), v.as_bytes().to_vec()));
    }
    c
}

#[test]
fn response_cookie_is_first_segment_of_set_cookie() {
    let c = response();
    assert_eq!(
        text(run("res.cook", &c, &[s("sid")])).as_deref(),
        Some("def")
    );
    // `Path=/x` is itself a cookie named Path; the `Path=/` attribute is not.
    assert_eq!(
        text(run("res.cook", &c, &[s("Path")])).as_deref(),
        Some("/x")
    );
}

#[test]
fn response_attributes_are_not_cookies() {
    let c = response();
    assert!(run("res.cook", &c, &[s("Max-Age")]).is_none());
    assert!(run("res.cook", &c, &[s("HttpOnly")]).is_none());
    assert_eq!(int(run("res.cook_cnt", &c, &[])), Some(3));
    assert_eq!(int(run("res.cook_cnt", &c, &[s("sid")])), Some(2));
}

#[test]
fn response_unnamed_cookie_is_first_and_scook_is_an_alias() {
    let c = response();
    assert_eq!(text(run("res.cook", &c, &[])).as_deref(), Some("abc"));
    assert_eq!(text(run("scook", &c, &[s("sid")])).as_deref(), Some("def"));
    assert_eq!(
        text(run("set-cookie", &c, &[s("sid")])).as_deref(),
        Some("def")
    );
}

#[test]
fn response_cook_val_and_names() {
    let c = response();
    assert_eq!(
        text(run("res.cook_names", &c, &[])).as_deref(),
        Some("sid,sid,Path")
    );
    assert_eq!(int(run("res.cook_val", &c, &[s("sid")])), None);
    assert_eq!(int(run("scook_val", &c, &[s("Path")])), None);
    let mut n = TestCtx::default();
    n.res_headers
        .push((b"Set-Cookie".to_vec(), b"n=-42; Secure".to_vec()));
    assert_eq!(int(run("res.cook_val", &n, &[s("n")])), Some(-42));
}

#[test]
fn cookie_name_argument_must_be_a_string_at_runtime() {
    // An integer argument is not a cookie name: the fetch fails instead of guessing.
    assert!(run("req.cook", &jar(), &[i(1)]).is_none());
}

#[test]
fn scook_cnt_counts_set_cookie_names_and_not_attributes() {
    let mut c = TestCtx::default();
    c.res_headers.push((b"Set-Cookie".to_vec(), b"a=1; Path=/".to_vec()));
    c.res_headers.push((b"Set-Cookie".to_vec(), b"b=2; Max-Age=5".to_vec()));
    c.res_headers.push((b"set-cookie".to_vec(), b"a=3".to_vec()));
    assert_eq!(int(run("scook_cnt", &c, &[])), Some(3));
    assert_eq!(int(run("scook_cnt", &c, &[s("a")])), Some(2));
    assert_eq!(int(run("scook_cnt", &c, &[s("Path")])), Some(0));
    assert_eq!(int(run("scook_cnt", &c, &[s("missing")])), Some(0));
}

#[test]
fn cookie_reads_the_request_cookie_in_a_request() {
    let c = TestCtx::get("/").header("Cookie", "a=1; b=2; a=3");
    assert_eq!(text(run("cookie", &c, &[s("b")])).as_deref(), Some("2"));
    assert_eq!(text(run("cookie", &c, &[s("a")])).as_deref(), Some("3"));
    assert_eq!(text(run("cookie", &c, &[])).as_deref(), Some("1"));
    assert!(run("cookie", &c, &[s("nope")]).is_none());
}

#[test]
fn cookie_reads_the_response_cookie_once_there_is_a_status() {
    let mut c = TestCtx::get("/").header("Cookie", "a=1");
    c.status = Some(200);
    c.res_headers.push((b"Set-Cookie".to_vec(), b"s=9; Path=/".to_vec()));
    assert_eq!(text(run("cookie", &c, &[s("s")])).as_deref(), Some("9"));
    assert!(run("cookie", &c, &[s("a")]).is_none());
}

#[test]
fn cookie_acl_iteration_checks_every_cookie_of_the_name() {
    let c = TestCtx::get("/").header("Cookie", "a=1; a=2; b=3");
    let each = def("cookie").each.expect("cookie iterates");
    let mut seen = Vec::new();
    let dynamic: &dyn uniproxy_acl::ctx::Ctx = &c;
    each(dynamic, &[s("a")], &mut |sample| {
        seen.push(text(Some(sample)).expect("text"));
        false
    });
    assert_eq!(seen, vec!["1", "2"]);
}
