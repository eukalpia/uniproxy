//! Stick-table fetches and converters in rules, over real sockets: the request counter that
//! blocks a client (`src_inc_gpc0` and `src_get_gpc0`), a table converter applied to a header, and
//! the tracked-entry fetches (`sc_tracked`, `sc_key`), what responses and bytes count, and the
//! actions in rules on the response.

use crate::support;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

#[test]
fn src_inc_and_get_gpc0_block_a_client_after_n_requests() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let cfg = format!(
            "stick_tables:\n  per_client: {{ type: ip, size: 1k, expire: 1m, store: [\"gpc0\"] }}\nsites:\n  a.test:\n    to: [\"{}\"]\n    http_request:\n      - \"set-header X-Count %[src_inc_gpc0(per_client)]\"\n      - \"deny status 429 if {{ src_get_gpc0(per_client) gt 3 }}\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let statuses = client(move || {
            (0..5)
                .map(|_| one(p, b"GET /a HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap().status)
                .collect::<Vec<_>>()
        })
        .await;
        assert_eq!(statuses, vec![200, 200, 200, 429, 429], "the fourth request makes gpc0 4 > 3");
        let seen = b.seen.borrow();
        assert_eq!(seen.len(), 3);
        let counts: Vec<_> = seen.iter().map(|s| s.header("x-count").unwrap_or_default()).collect();
        assert_eq!(counts, ["1", "2", "3"], "src_inc_gpc0 returns the counter after the increment");
    });
}

#[test]
fn table_converter_reads_the_entry_of_a_header_value() {
    rt::block_on(async {
        let b = backend(|s| if s.head.contains("/mark") { ok("m") } else { ok("r") });
        let cfg = format!(
            "stick_tables:\n  users: {{ type: string, len: 32, size: 1k, expire: 1m, store: [\"gpc0\"] }}\nsites:\n  a.test:\n    to: [\"{}\"]\n    http_request:\n      - \"track-sc0 hdr(x-user) table users\"\n      - \"sc-inc-gpc0(0) if {{ path /mark }}\"\n      - \"set-header X-Gpc %[hdr(x-user),table_gpc0(users)]\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let r = client(move || {
            let get = |path: &str, user: &str| {
                one(p, format!("GET {path} HTTP/1.1\r\nHost: a.test\r\nX-User: {user}\r\n\r\n").as_bytes()).unwrap()
            };
            (
                get("/mark", "alice").status,
                get("/read", "alice").status,
                get("/read", "bob").status,
            )
        })
        .await;
        assert_eq!(r, (200, 200, 200));
        let seen = b.seen.borrow();
        assert_eq!(seen[1].header("x-gpc").as_deref(), Some("1"), "alice's gpc0 was incremented");
        assert_eq!(seen[2].header("x-gpc").as_deref(), Some("0"), "bob has an entry with gpc0 0");
    });
}

#[test]
fn sc_tracked_and_sc_key_describe_the_tracked_entry() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let cfg = format!(
            "stick_tables:\n  users: {{ type: string, len: 32, size: 1k, expire: 1m, store: [\"gpc0\"] }}\nsites:\n  a.test:\n    to: [\"{}\"]\n    http_request:\n      - \"track-sc1 hdr(x-user) table users\"\n      - \"set-header X-Tracked %[sc1_tracked]\"\n      - \"set-header X-Key %[sc_key(1)]\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let r = client(move || {
            (
                one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\nX-User: alice\r\n\r\n").unwrap().status,
                one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap().status,
            )
        })
        .await;
        assert_eq!(r, (200, 200));
        let seen = b.seen.borrow();
        assert_eq!(seen[0].header("x-tracked").as_deref(), Some("1"));
        assert_eq!(seen[0].header("x-key").as_deref(), Some("alice"));
        assert_eq!(seen[1].header("x-tracked").as_deref(), Some("0"), "nothing is tracked without the header");
    });
}

#[test]
fn http_fail_counts_5xx_but_not_501_or_505() {
    rt::block_on(async {
        let b = backend(|s| {
            if s.head.contains("/x501") {
                b"HTTP/1.1 501 Not Implemented\r\ncontent-length: 0\r\n\r\n".to_vec()
            } else if s.head.contains("/y500") {
                b"HTTP/1.1 500 Internal Server Error\r\ncontent-length: 0\r\n\r\n".to_vec()
            } else {
                ok("x")
            }
        });
        let cfg = format!(
            "stick_tables:\n  per_ip: {{ type: ip, size: 1k, expire: 1m, store: [\"http_fail_cnt\", \"http_err_cnt\"] }}\nsites:\n  a.test:\n    to: [\"{}\"]\n    http_request:\n      - \"track-sc0 src table per_ip\"\n      - \"set-header X-Fail %[sc0_http_fail_cnt]\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let statuses = client(move || {
            ["/x501", "/y500", "/z"]
                .iter()
                .map(|path| one(p, format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n\r\n").as_bytes()).unwrap().status)
                .collect::<Vec<_>>()
        })
        .await;
        assert_eq!(statuses, vec![501, 500, 200]);
        let seen = b.seen.borrow();
        assert_eq!(seen[2].header("x-fail").as_deref(), Some("1"), "only the 500 is a server failure");
    });
}

/// Rules on the response change and read the entry that the request tracks: here a client that
/// asks for pages that do not exist is refused.
#[test]
fn rules_on_the_response_count_for_the_tracked_entry() {
    rt::block_on(async {
        let b = backend(|s| match s.head.contains("/no") {
            true => b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n".to_vec(),
            false => ok("x"),
        });
        let cfg = format!(
            "stick_tables:\n  scan: {{ type: ip, size: 1k, expire: 1m, store: [\"gpc0\", \"http_err_cnt\"] }}\nsites:\n  a.test:\n    to: [\"{}\"]\n    http_request:\n      - \"track-sc0 src\"\n      - \"deny status 403 if {{ sc0_get_gpc0 gt 1 }}\"\n    http_response:\n      - \"sc-inc-gpc0(0) if {{ status 404 }}\"\n      - \"set-header X-Errors %[sc0_http_err_cnt]\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let got = client(move || {
            ["/", "/no", "/no", "/", "/"]
                .iter()
                .map(|path| one(p, format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n\r\n").as_bytes()).unwrap())
                .map(|r| (r.status, r.header("x-errors")))
                .collect::<Vec<_>>()
        })
        .await;
        let e = |n: &str| Some(n.to_string());
        // The status is counted before the rules see the response, and once.
        assert_eq!(got, [(200, e("0")), (404, e("1")), (404, e("2")), (403, None), (403, None)]);
    });
}

/// An entry that is first tracked by a rule on the response counts that response once.
#[test]
fn an_entry_tracked_on_the_response_counts_its_status_once() {
    rt::block_on(async {
        let b = backend(|_| b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n".to_vec());
        let cfg = format!(
            "stick_tables:\n  t: {{ type: ip, size: 1k, expire: 1m, store: [\"http_err_cnt\", \"http_req_cnt\"] }}\nsites:\n  a.test:\n    to: [\"{}\"]\n    http_response:\n      - \"set-header X-Before %[src_http_err_cnt(t)]\"\n      - \"track-sc1 src table t\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let before = client(move || {
            let ask = || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap().header("x-before").unwrap();
            [ask(), ask(), ask()]
        })
        .await;
        assert_eq!(before, ["0", "1", "2"]);
    });
}

/// Bytes of both directions: the head and the body, whether the body comes at once or later.
#[test]
fn bytes_of_requests_and_responses_are_counted() {
    rt::block_on(async {
        let b = backend(|_| ok("0123456789"));
        let cfg = format!(
            "stick_tables:\n  t: {{ type: ip, size: 1k, expire: 1m, store: [\"bytes_in_cnt\", \"bytes_out_cnt\"] }}\nsites:\n  a.test:\n    to: [\"{}\"]\n    http_request:\n      - \"track-sc0 src if {{ method POST }}\"\n      - \"set-header X-In %[src_kbytes_in(t)]\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        client(move || {
            // 64 KiB and then some, more than what goes out with the head.
            let mut post = format!("POST /up HTTP/1.1\r\nHost: a.test\r\ncontent-length: {}\r\n\r\n", 65 * 1024).into_bytes();
            post.resize(post.len() + 65 * 1024, b'a');
            assert_eq!(one(p, &post).unwrap().status, 200);
            let mut chunked = b"POST /up HTTP/1.1\r\nHost: a.test\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
            for _ in 0..35 {
                chunked.extend_from_slice(b"400\r\n");
                chunked.resize(chunked.len() + 1024, b'b');
                chunked.extend_from_slice(b"\r\n");
            }
            chunked.extend_from_slice(b"0\r\n\r\n");
            assert_eq!(one(p, &chunked).unwrap().status, 200);
            assert_eq!(one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap().status, 200);
        })
        .await;
        let seen = b.seen.borrow();
        assert_eq!(seen.last().unwrap().header("x-in").as_deref(), Some("100"), "65 and 35 KiB, and the heads");
    });
}

/// `deny` is the client's error, also when it lies about the reason.
#[test]
fn a_refusal_counts_as_an_error_whatever_its_status() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let cfg = format!(
            "stick_tables:\n  t: {{ type: ip, size: 1k, expire: 1m, store: [\"http_err_cnt\", \"http_fail_cnt\"] }}\nsites:\n  a.test:\n    to: [\"{}\"]\n    http_request:\n      - \"track-sc0 src\"\n      - \"deny status 503 if {{ path /x }}\"\n      - \"set-header X-Counts %[sc0_http_err_cnt]/%[sc0_http_fail_cnt]\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let status = client(move || {
            let status = one(p, b"GET /x HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap().status;
            one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            status
        })
        .await;
        assert_eq!(status, 503);
        assert_eq!(b.seen.borrow()[0].header("x-counts").as_deref(), Some("1/0"));
    });
}

/// A misspelt table is found when the configuration is loaded, not by nothing ever matching.
#[test]
fn rules_name_only_tables_that_exist() {
    let build = |tables: &str, rule: &str| {
        let cfg = format!("stick_tables:\n{tables}sites:\n  a.test:\n    to: [\"127.0.0.1:1\"]\n    http_request:\n      - \"{rule}\"\n");
        let cfg = uniproxy_config::from_yaml(&cfg, "t.yaml").unwrap_or_else(|e| panic!("{e:?}"));
        uniproxy_http::HttpService::build(&cfg, HttpOptions::default(), |a| match a {
            uniproxy_config::model::Address::Ip(sa) => Ok(*sa),
            other => Err(format!("{other:?}")),
        })
        .map(drop)
    };
    let one = "  t: { type: ip, size: 1k, expire: 1m, store: [\"gpc0\"] }\n";
    let two = &format!("{one}  u: {{ type: ip, size: 1k, expire: 1m, store: [\"gpc0\"] }}\n");
    for good in ["track-sc0 src", "track-sc0 src table t", "deny if { src_get_gpc0(t) gt 1 }", "deny if { src,table_gpc0(t) gt 1 }"] {
        assert_eq!(build(one, good), Ok(()), "{good}");
    }
    for (tables, bad, why) in [
        (one, "track-sc0 src table tt", "there is no stick table 'tt'"),
        (one, "deny if { src_get_gpc0(tt) gt 1 }", "there is no stick table 'tt'"),
        (one, "deny if { sc0_get_gpc0(tt) gt 1 }", "there is no stick table 'tt'"),
        (one, "deny if { src,in_table(tt) }", "there is no stick table 'tt'"),
        (two, "track-sc0 src", "there are 2 stick tables"),
        (one, "deny if { sc_get_gpc(100,0) gt 1 }", "the index must be 0 to 99"),
        (one, "deny if { sc_conn_cnt(3) gt 1 }", "the counter must be 0, 1 or 2"),
    ] {
        let e = build(tables, bad).expect_err(bad);
        assert!(e.contains(why), "{bad}: {e}");
    }
}
