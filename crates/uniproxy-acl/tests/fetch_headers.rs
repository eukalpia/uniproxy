//! `hdr`, `fhdr`, `hdr_cnt`, `hdr_val`, `*_names` (HAProxy 7.3.6).
//!
//! Rules under test (configuration.txt, req.hdr / req.fhdr / req.hdr_cnt):
//! - `hdr` splits every header value on commas; `fhdr` never splits.
//! - Occurrences are counted over the comma parts (see `hdr_cnt`, which counts parts).
//!   Positive N = Nth from the first, negative N = from the last, no argument = last.
//! - Header names match case-insensitively.

use crate::fetch_common;

use fetch_common::{i, int, run, s, text};
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::sample::Sample;

/// Request headers, in received order:
///   X-A: a, b
///   x-a: c
///   Host: example.com
fn ctx() -> TestCtx {
    TestCtx::get("/")
        .header("X-A", "a, b")
        .header("x-a", "c")
        .header("Host", "example.com")
}

#[test]
fn hdr_without_occurrence_returns_last_comma_part() {
    assert_eq!(
        text(run("req.hdr", &ctx(), &[s("x-a")])).as_deref(),
        Some("c")
    );
    assert_eq!(text(run("hdr", &ctx(), &[s("X-A")])).as_deref(), Some("c"));
}

#[test]
fn hdr_positive_occurrence_counts_comma_parts_from_first() {
    let c = ctx();
    assert_eq!(
        text(run("hdr", &c, &[s("x-a"), i(1)])).as_deref(),
        Some("a")
    );
    assert_eq!(
        text(run("hdr", &c, &[s("x-a"), i(2)])).as_deref(),
        Some("b")
    );
    assert_eq!(
        text(run("hdr", &c, &[s("x-a"), i(3)])).as_deref(),
        Some("c")
    );
    assert!(run("hdr", &c, &[s("x-a"), i(4)]).is_none());
}

#[test]
fn hdr_negative_occurrence_counts_from_last() {
    let c = ctx();
    assert_eq!(
        text(run("hdr", &c, &[s("x-a"), i(-1)])).as_deref(),
        Some("c")
    );
    assert_eq!(
        text(run("hdr", &c, &[s("x-a"), i(-2)])).as_deref(),
        Some("b")
    );
    assert_eq!(
        text(run("hdr", &c, &[s("x-a"), i(-3)])).as_deref(),
        Some("a")
    );
    assert!(run("hdr", &c, &[s("x-a"), i(-4)]).is_none());
}

#[test]
fn hdr_zero_occurrence_matches_nothing_at_runtime() {
    // Rejected at config load (see fetch_table.rs); the fetch itself must not panic.
    assert!(run("hdr", &ctx(), &[s("x-a"), i(0)]).is_none());
}

#[test]
fn hdr_missing_header_fails() {
    assert!(run("hdr", &ctx(), &[s("x-missing")]).is_none());
}

#[test]
fn hdr_trims_optional_whitespace_around_parts() {
    let c = TestCtx::get("/").header("X-S", "  spaced\t ,\tx  ");
    assert_eq!(
        text(run("hdr", &c, &[s("x-s"), i(1)])).as_deref(),
        Some("spaced")
    );
    assert_eq!(
        text(run("hdr", &c, &[s("x-s"), i(2)])).as_deref(),
        Some("x")
    );
}

#[test]
fn hdr_keeps_empty_comma_parts() {
    // Documented choice: every comma yields a part, empty parts included.
    let c = TestCtx::get("/").header("X-E", "a,,b");
    assert_eq!(int(run("hdr_cnt", &c, &[s("x-e")])), Some(3));
    assert_eq!(text(run("hdr", &c, &[s("x-e"), i(2)])).as_deref(), Some(""));
}

#[test]
fn fhdr_never_splits_on_commas() {
    let c = ctx();
    assert_eq!(text(run("req.fhdr", &c, &[s("x-a")])).as_deref(), Some("c"));
    assert_eq!(
        text(run("fhdr", &c, &[s("x-a"), i(1)])).as_deref(),
        Some("a, b")
    );
    assert_eq!(
        text(run("req.fhdr", &c, &[s("x-a"), i(2)])).as_deref(),
        Some("c")
    );
    assert_eq!(
        text(run("req.fhdr", &c, &[s("x-a"), i(-2)])).as_deref(),
        Some("a, b")
    );
    assert!(run("req.fhdr", &c, &[s("x-a"), i(3)]).is_none());
}

#[test]
fn fhdr_keeps_commas_inside_user_agent_like_values() {
    let c = TestCtx::get("/").header("User-Agent", "Mozilla/5.0 (X11, Linux)");
    assert_eq!(
        text(run("req.fhdr", &c, &[s("user-agent")])).as_deref(),
        Some("Mozilla/5.0 (X11, Linux)")
    );
    assert_eq!(
        text(run("req.hdr", &c, &[s("user-agent")])).as_deref(),
        Some("Linux)")
    );
}

#[test]
fn hdr_cnt_counts_comma_parts_and_no_name_counts_all_parts() {
    let c = ctx();
    assert_eq!(int(run("hdr_cnt", &c, &[s("x-a")])), Some(3));
    assert_eq!(int(run("req.hdr_cnt", &c, &[s("Host")])), Some(1));
    // X-A: 2 parts, x-a: 1 part, Host: 1 part.
    assert_eq!(int(run("req.hdr_cnt", &c, &[])), Some(4));
    assert_eq!(int(run("req.hdr_cnt", &c, &[s("x-missing")])), Some(0));
}

#[test]
fn fhdr_cnt_counts_header_lines_and_no_name_counts_fields() {
    let c = ctx();
    assert_eq!(int(run("req.fhdr_cnt", &c, &[s("x-a")])), Some(2));
    assert_eq!(int(run("req.fhdr_cnt", &c, &[])), Some(3));
}

#[test]
fn hdr_val_parses_last_or_selected_part_as_integer() {
    let c = TestCtx::get("/")
        .header("Content-Length", " 42 ")
        .header("X-N", "4, 5")
        .header("X-N", "x");
    assert_eq!(
        int(run("req.hdr_val", &c, &[s("content-length")])),
        Some(42)
    );
    assert_eq!(int(run("hdr_val", &c, &[s("x-n"), i(1)])), Some(4));
    assert_eq!(
        int(run("hdr_val", &c, &[s("x-n")])),
        None,
        "last part is `x`, not an integer"
    );
    assert_eq!(int(run("hdr_val", &c, &[s("x-n"), i(-2)])), Some(5));
}

#[test]
fn hdr_val_rejects_non_decimal() {
    let c = TestCtx::get("/")
        .header("X-N", "12abc")
        .header("X-M", "+7")
        .header("X-B", "-9");
    assert_eq!(int(run("hdr_val", &c, &[s("x-n")])), None);
    assert_eq!(int(run("hdr_val", &c, &[s("x-m")])), Some(7));
    assert_eq!(int(run("hdr_val", &c, &[s("x-b")])), Some(-9));
}

#[test]
fn hdr_names_lists_names_in_order_with_delimiter() {
    let c = ctx();
    assert_eq!(
        text(run("req.hdr_names", &c, &[])).as_deref(),
        Some("X-A,x-a,Host")
    );
    assert_eq!(
        text(run("req.hdr_names", &c, &[s(";")])).as_deref(),
        Some("X-A;x-a;Host")
    );
    // Only the first character of the delimiter is considered.
    assert_eq!(
        text(run("req.hdr_names", &c, &[s("|-")])).as_deref(),
        Some("X-A|x-a|Host")
    );
}

#[test]
fn response_headers_use_the_same_rules() {
    let mut c = TestCtx::default();
    c.res_headers
        .push((b"Vary".to_vec(), b"Accept, Accept-Encoding".to_vec()));
    c.res_headers.push((b"vary".to_vec(), b"Cookie".to_vec()));
    assert_eq!(
        text(run("res.hdr", &c, &[s("vary")])).as_deref(),
        Some("Cookie")
    );
    assert_eq!(
        text(run("res.hdr", &c, &[s("vary"), i(2)])).as_deref(),
        Some("Accept-Encoding")
    );
    assert_eq!(
        text(run("res.hdr", &c, &[s("vary"), i(-3)])).as_deref(),
        Some("Accept")
    );
    assert_eq!(int(run("res.hdr_cnt", &c, &[s("vary")])), Some(3));
    assert_eq!(
        text(run("res.fhdr", &c, &[s("vary"), i(1)])).as_deref(),
        Some("Accept, Accept-Encoding")
    );
    assert_eq!(int(run("res.fhdr_cnt", &c, &[s("vary")])), Some(2));
    assert_eq!(
        text(run("res.hdr_names", &c, &[])).as_deref(),
        Some("Vary,vary")
    );
    assert_eq!(int(run("res.hdr_val", &c, &[s("vary")])), None);
}

#[test]
fn request_and_response_headers_are_separate_namespaces() {
    let mut c = ctx();
    c.res_headers.push((b"X-A".to_vec(), b"resp".to_vec()));
    assert_eq!(
        text(run("res.hdr", &c, &[s("x-a")])).as_deref(),
        Some("resp")
    );
    assert_eq!(text(run("req.hdr", &c, &[s("x-a")])).as_deref(), Some("c"));
}

#[test]
fn header_fetch_results_borrow_from_the_context() {
    let c = ctx();
    match run("req.hdr", &c, &[s("host")]) {
        Some(Sample::Str(std::borrow::Cow::Borrowed(_))) => {}
        other => panic!("expected a borrowed string, got {other:?}"),
    }
}

#[test]
fn shdr_is_the_response_side_of_hdr() {
    let mut c = TestCtx::default();
    c.res_headers.push((b"X-S".to_vec(), b"a, b".to_vec()));
    c.res_headers.push((b"x-s".to_vec(), b"c".to_vec()));
    assert_eq!(text(run("shdr", &c, &[s("x-s")])).as_deref(), Some("c"));
    assert_eq!(text(run("shdr", &c, &[s("x-s"), i(1)])).as_deref(), Some("a"));
    assert_eq!(text(run("shdr", &c, &[s("x-s"), i(-2)])).as_deref(), Some("b"));
    assert!(run("shdr", &TestCtx::get("/").header("X-S", "req"), &[s("x-s")]).is_none());
}

#[test]
fn shdr_cnt_counts_response_comma_parts() {
    let mut c = TestCtx::default();
    c.res_headers.push((b"X-S".to_vec(), b"a, b".to_vec()));
    c.res_headers.push((b"x-s".to_vec(), b"c".to_vec()));
    assert_eq!(int(run("shdr_cnt", &c, &[s("x-s")])), Some(3));
    assert_eq!(int(run("shdr_cnt", &c, &[s("absent")])), Some(0));
    assert_eq!(int(run("shdr_cnt", &c, &[])), Some(3));
}

#[test]
fn shdr_val_parses_the_selected_response_part_as_integer() {
    let mut c = TestCtx::default();
    c.res_headers.push((b"X-N".to_vec(), b"42, 7".to_vec()));
    c.res_headers.push((b"X-N".to_vec(), b" 9 ".to_vec()));
    assert_eq!(int(run("shdr_val", &c, &[s("x-n")])), Some(9));
    assert_eq!(int(run("shdr_val", &c, &[s("x-n"), i(1)])), Some(42));
    assert_eq!(int(run("shdr_val", &c, &[s("x-n"), i(2)])), Some(7));
    c.res_headers.push((b"X-Bad".to_vec(), b"12x".to_vec()));
    assert_eq!(int(run("shdr_val", &c, &[s("x-bad")])), None);
}
