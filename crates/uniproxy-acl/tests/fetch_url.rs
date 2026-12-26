//! URL-derived fetches (HAProxy 7.3.6): `url`, `path`, `pathq`, `query`, `base`, `base32`,
//! `url32`, `url_ip`, `url_port`, `url_param` / `urlp`, `urlp_val`, `method`, `meth`, `req.ver`.

use crate::fetch_common;

use fetch_common::{int, run, s, text};
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::sample::Sample;

fn at(url: &str) -> TestCtx {
    TestCtx::get(url)
}

#[test]
fn url_is_the_request_target_as_received() {
    assert_eq!(
        text(run("url", &at("/a/b?x=1#f"), &[])).as_deref(),
        Some("/a/b?x=1#f")
    );
    assert_eq!(text(run("url", &at("*"), &[])).as_deref(), Some("*"));
}

#[test]
fn path_stops_before_the_question_mark() {
    assert_eq!(
        text(run("path", &at("/a/b.html?x=1&y=2"), &[])).as_deref(),
        Some("/a/b.html")
    );
    assert_eq!(text(run("path", &at("/p"), &[])).as_deref(), Some("/p"));
    assert_eq!(text(run("path", &at("/p?"), &[])).as_deref(), Some("/p"));
}

#[test]
fn path_of_absolute_form_drops_scheme_and_authority() {
    assert_eq!(
        text(run("path", &at("http://ex.com:8080/x/y?q=1"), &[])).as_deref(),
        Some("/x/y")
    );
    assert_eq!(
        text(run("path", &at("http://ex.com"), &[])).as_deref(),
        Some("/")
    );
    assert_eq!(
        text(run("path", &at("http://ex.com?x"), &[])).as_deref(),
        Some("/")
    );
}

#[test]
fn path_fails_for_asterisk_and_authority_forms() {
    assert!(run("path", &at("*"), &[]).is_none());
    assert!(run("path", &at("ex.com:443"), &[]).is_none());
}

#[test]
fn pathq_is_path_plus_query_in_origin_form() {
    assert_eq!(
        text(run("pathq", &at("/a?x=1"), &[])).as_deref(),
        Some("/a?x=1")
    );
    assert_eq!(
        text(run("pathq", &at("http://ex.com/a?x=1"), &[])).as_deref(),
        Some("/a?x=1")
    );
    assert_eq!(
        text(run("pathq", &at("http://ex.com?x=1"), &[])).as_deref(),
        Some("/?x=1")
    );
}

#[test]
fn query_is_after_first_question_mark() {
    assert_eq!(
        text(run("query", &at("/a?x=1&y=2"), &[])).as_deref(),
        Some("x=1&y=2")
    );
    assert_eq!(
        text(run("query", &at("/a?x=1?y"), &[])).as_deref(),
        Some("x=1?y")
    );
}

#[test]
fn query_is_absent_without_question_mark_and_empty_with_nothing_after_it() {
    assert!(run("query", &at("/a"), &[]).is_none());
    assert_eq!(text(run("query", &at("/a?"), &[])).as_deref(), Some(""));
}

#[test]
fn query_with_qm_keeps_the_question_mark_only_when_nonempty() {
    assert_eq!(
        text(run("query", &at("/a?x=1"), &[s("with_qm")])).as_deref(),
        Some("?x=1")
    );
    assert_eq!(
        text(run("query", &at("/a?"), &[s("with_qm")])).as_deref(),
        Some("")
    );
    assert!(run("query", &at("/a"), &[s("with_qm")]).is_none());
}

#[test]
fn base_is_host_header_then_path() {
    let c = TestCtx::get("/a/b?x").header("Host", "Example.com:80");
    assert_eq!(
        text(run("base", &c, &[])).as_deref(),
        Some("Example.com:80/a/b")
    );
}

#[test]
fn base_uses_host_header_not_absolute_form_authority() {
    let c = TestCtx::get("http://other.org/a").header("Host", "example.com");
    assert_eq!(text(run("base", &c, &[])).as_deref(), Some("example.com/a"));
}

#[test]
fn base_fails_without_host_header() {
    assert!(run("base", &at("/a"), &[]).is_none());
}

#[test]
fn base32_and_url32_are_sdbm_with_avalanche_of_base_and_url() {
    // Reference values computed from the documented formula (SDBM, then the avalanche
    // step implemented in fetch/hash.rs) by an independent script.
    let c = TestCtx::get("/a/b?x=1").header("Host", "example.com");
    assert_eq!(int(run("base32", &c, &[])), Some(1_232_305_883));
    assert_eq!(int(run("url32", &c, &[])), Some(2_181_259_958));
    let other = TestCtx::get("/a/c?x=1").header("Host", "example.com");
    assert_ne!(int(run("base32", &other, &[])), int(run("base32", &c, &[])));
    // url32 covers the query, base32 does not.
    let q = TestCtx::get("/a/b?x=2").header("Host", "example.com");
    assert_eq!(int(run("base32", &q, &[])), int(run("base32", &c, &[])));
    assert_ne!(int(run("url32", &q, &[])), int(run("url32", &c, &[])));
    assert!(run("base32", &at("/a"), &[]).is_none());
}

#[test]
fn url_ip_only_for_address_hosts() {
    match run("url_ip", &at("http://192.0.2.10:8080/x"), &[]) {
        Some(Sample::Ip(ip)) => assert_eq!(ip.to_string(), "192.0.2.10"),
        other => panic!("expected ip, got {other:?}"),
    }
    match run("url_ip", &at("http://[2001:db8::1]/"), &[]) {
        Some(Sample::Ip(ip)) => assert_eq!(ip.to_string(), "2001:db8::1"),
        other => panic!("expected ip, got {other:?}"),
    }
    assert!(run("url_ip", &at("http://name.example/"), &[]).is_none());
    assert!(run("url_ip", &at("/relative"), &[]).is_none());
}

#[test]
fn url_port_defaults_to_80_and_requires_address_host() {
    assert_eq!(
        int(run("url_port", &at("http://192.0.2.10:8080/"), &[])),
        Some(8080)
    );
    assert_eq!(
        int(run("url_port", &at("http://192.0.2.10/"), &[])),
        Some(80)
    );
    assert_eq!(
        int(run("url_port", &at("http://[2001:db8::1]:443/"), &[])),
        Some(443)
    );
    assert!(run("url_port", &at("http://name.example:8080/"), &[]).is_none());
}

fn params() -> TestCtx {
    at("/p?a=1&b=2;c=3&a=4&flag&A=upper")
}

#[test]
fn url_param_returns_first_occurrence_borrowed_and_undecoded() {
    assert_eq!(
        text(run("url_param", &params(), &[s("a")])).as_deref(),
        Some("1")
    );
    assert_eq!(
        text(run("url_param", &params(), &[s("b")])).as_deref(),
        Some("2")
    );
    let c = at("/p?v=x%20y%2Bz");
    assert_eq!(
        text(run("url_param", &c, &[s("v")])).as_deref(),
        Some("x%20y%2Bz")
    );
}

#[test]
fn url_param_names_are_case_sensitive_unless_i_flag() {
    assert_eq!(
        text(run("url_param", &params(), &[s("A")])).as_deref(),
        Some("upper")
    );
    assert_eq!(
        text(run("url_param", &params(), &[s("a"), s("&"), s("i")])).as_deref(),
        Some("1")
    );
    assert_eq!(
        text(run("url_param", &params(), &[s("AA"), s("&"), s("i")])),
        None
    );
}

#[test]
fn url_param_stops_at_ampersand_and_semicolon() {
    // `c` follows `;`, which is not a start delimiter with the default `&`: not found.
    assert!(run("url_param", &params(), &[s("c")]).is_none());
}

#[test]
fn url_param_without_name_returns_first_parameter() {
    assert_eq!(text(run("url_param", &params(), &[])).as_deref(), Some("1"));
}

#[test]
fn url_param_custom_delimiter_starts_and_ends_a_parameter() {
    let c = at("/foo;JSESSIONID=abc;x=1");
    assert_eq!(
        text(run("urlp", &c, &[s("JSESSIONID"), s(";")])).as_deref(),
        Some("abc")
    );
    assert_eq!(
        text(run("urlp", &c, &[s("x"), s(";")])).as_deref(),
        Some("1")
    );
    // Without the delimiter the path part is not searched.
    assert!(run("urlp", &c, &[s("JSESSIONID")]).is_none());
}

#[test]
fn url_param_needs_a_question_mark_or_delimiter_to_start() {
    assert!(run("url_param", &at("/p;a=1"), &[s("a")]).is_none());
}

#[test]
fn url_param_without_equals_has_empty_value() {
    assert_eq!(
        text(run("url_param", &params(), &[s("flag")])).as_deref(),
        Some("")
    );
}

#[test]
fn urlp_val_converts_integer_value() {
    let c = at("/p?page=12&q=zz");
    assert_eq!(int(run("urlp_val", &c, &[s("page")])), Some(12));
    assert_eq!(int(run("urlp_val", &c, &[s("q")])), None);
}

#[test]
fn url_param_splits_at_first_question_mark_only_and_scales_linearly() {
    // A second '?' is part of the preceding value, not a new parameter delimiter.
    let nested = at("/?a=b?admin=1");
    assert!(run("url_param", &nested, &[s("admin")]).is_none());
    assert_eq!(text(run("url_param", &nested, &[s("a")])).as_deref(), Some("b?admin=1"));

    // Honest heavy query string: hundreds of legitimate parameters work cleanly.
    let mut heavy = String::from("/search?");
    for i in 0..300 {
        if i > 0 {
            heavy.push('&');
        }
        heavy.push_str(&format!("k{i}=v{i}"));
    }
    let heavy_ctx = at(&heavy);
    assert_eq!(text(run("url_param", &heavy_ctx, &[s("k299")])).as_deref(), Some("v299"));

    // Pathological repeated '?' must remain O(n), not O(n^2): 16 KiB completes in well under 50 ms
    // even in unoptimized debug builds (quadratic took hundreds of milliseconds).
    let mut qs = String::with_capacity(16 * 1024 + 1);
    qs.push('/');
    for _ in 0..(16 * 1024) {
        qs.push('?');
    }
    let abuse = at(&qs);
    let t0 = std::time::Instant::now();
    assert!(run("url_param", &abuse, &[s("admin")]).is_none());
    let elapsed = t0.elapsed();
    assert!(
        elapsed < std::time::Duration::from_millis(50),
        "16 KiB of '?' took {elapsed:?} (expected linear time)"
    );
}

#[test]
fn method_and_meth_are_strings() {
    let c = TestCtx {
        method: Some(b"PUT".to_vec()),
        ..TestCtx::get("/")
    };
    assert_eq!(text(run("method", &c, &[])).as_deref(), Some("PUT"));
    assert_eq!(
        text(run("meth", &at("/"), &[s("HEAD")])).as_deref(),
        Some("HEAD")
    );
    assert!(run("method", &TestCtx::default(), &[]).is_none());
}

#[test]
fn req_ver_is_major_dot_minor_or_fails() {
    assert_eq!(text(run("req.ver", &at("/"), &[])).as_deref(), Some("1.1"));
    assert_eq!(text(run("req_ver", &at("/"), &[])).as_deref(), Some("1.1"));
    let bad = TestCtx {
        version: Some(b"HTTP/1.1".to_vec()),
        ..TestCtx::get("/")
    };
    assert!(run("req.ver", &bad, &[]).is_none());
    let none = TestCtx {
        version: None,
        ..TestCtx::get("/")
    };
    assert!(run("req.ver", &none, &[]).is_none());
}

#[test]
fn status_is_the_response_status_code() {
    let c = TestCtx {
        status: Some(302),
        ..TestCtx::default()
    };
    assert_eq!(int(run("status", &c, &[])), Some(302));
    assert!(run("status", &TestCtx::default(), &[]).is_none());
}

#[test]
fn url_fetches_never_see_a_missing_url() {
    let c = TestCtx::default();
    for name in [
        "url",
        "path",
        "pathq",
        "query",
        "url_param",
        "base",
        "url_ip",
        "url_port",
    ] {
        assert!(run(name, &c, &[]).is_none(), "{name}");
    }
}
