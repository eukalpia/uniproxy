//! http_request / http_response rules wired into the proxy.

use crate::support;
use std::io::Write;

use support::*;
use uniproxy_http::{HttpOptions, HttpService};
use uniproxy_rt as rt;

fn with_rules(backend: std::net::SocketAddr, extra: &str) -> String {
    format!("sites:\n  a.test:\n    to: [\"{backend}\"]\n{extra}")
}

#[test]
fn deny_and_return_answer_without_reaching_the_backend() {
    rt::block_on(async {
        let b = backend(|_| ok("backend"));
        let cfg = with_rules(
            b.addr,
            "    acls:\n      admin: \"path_beg /admin\"\n    http_request:\n      - \"deny status 403 if admin\"\n      - \"return status 200 content-type text/plain string pong if { path /ping }\"\n",
        );
        let p = proxy(&cfg, HttpOptions::default());
        let (d, r, ok) = client(move || {
            (
                one(p, b"GET /admin/x HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap(),
                one(p, b"GET /ping HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap(),
                one(p, b"GET /ok HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap(),
            )
        })
        .await;
        assert_eq!(d.status, 403);
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"pong");
        assert_eq!(r.header("content-type").as_deref(), Some("text/plain"));
        assert_eq!(ok.body, b"backend");
        assert_eq!(b.seen.borrow().len(), 1, "denied requests reached the backend");
    });
}

#[test]
fn request_edits_reach_the_backend_and_steer_routing() {
    rt::block_on(async {
        let old = backend(|_| ok("old"));
        let new = backend(|_| ok("new"));
        let cfg = format!(
            "sites:\n  a.test:\n    http_request:\n      - \"set-header X-Client %[src]\"\n      - \"del-header X-Secret\"\n      - \"replace-path ^/legacy/(.*) /v2/\\\\1\"\n    routes:\n      - path: /v2/*\n        to: [\"{}\"]\n        http_request:\n          - \"set-header X-Route v2\"\n      - to: [\"{}\"]\n",
            new.addr, old.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let r = client(move || one(p, b"GET /legacy/item?q=1 HTTP/1.1\r\nHost: a.test\r\nX-Secret: s\r\n\r\n").unwrap()).await;
        assert_eq!(r.body, b"new", "the rewritten path must pick the /v2 route");
        let seen = new.seen.borrow();
        assert!(seen[0].head.starts_with("GET /v2/item?q=1 HTTP/1.1\r\n"), "{}", seen[0].head);
        assert_eq!(seen[0].header("x-client").as_deref(), Some("127.0.0.1"));
        assert_eq!(seen[0].header("x-route").as_deref(), Some("v2"));
        assert_eq!(seen[0].header("x-secret"), None);
        assert_eq!(old.seen.borrow().len(), 0);
    });
}

#[test]
fn a_block_of_the_request_headers_is_restored_by_set_headers_bin() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let cfg = with_rules(
            b.addr,
            "    http_request:\n      - \"set-var(txn.saved) req.hdrs_bin\"\n      - \"set-header X-Keep changed\"\n      - \"del-header X-Secret\"\n      - \"set-headers-bin var(txn.saved) prefix X-Keep\"\n",
        );
        let p = proxy(&cfg, HttpOptions::default());
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Keep: 1\r\nX-Secret: s\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 200);
        let seen = b.seen.borrow();
        assert_eq!(seen[0].header("x-keep").as_deref(), Some("1"), "{}", seen[0].head);
        assert_eq!(seen[0].header("x-secret"), None);
    });
}

#[test]
fn a_map_file_sets_the_variables_a_request_header_is_built_from() {
    rt::block_on(async {
        let path = std::env::temp_dir().join(format!("uniproxy-http-from-map-{}.map", std::process::id()));
        std::fs::write(&path, "plan free plus\ncount 3\n").expect("write the map");
        let b = backend(|_| ok("x"));
        let cfg = with_rules(
            b.addr,
            &format!(
                "    http_request:\n      - \"set-vars-from-map(txn,{},int)\"\n      - \"set-header X-Count %[var(txn.count)]\"\n",
                path.display()
            ),
        );
        let p = proxy(&cfg, HttpOptions::default());
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        let _ = std::fs::remove_file(&path);
        assert_eq!(r.status, 200);
        let seen = b.seen.borrow();
        assert_eq!(seen[0].header("x-count").as_deref(), Some("3"));
    });
}

#[test]
fn rewritten_path_is_checked_for_traversal() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let cfg = with_rules(b.addr, "    http_request:\n      - \"set-path /a/../etc/passwd\"\n");
        let p = proxy(&cfg, HttpOptions::default());
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 400);
        assert_eq!(b.seen.borrow().len(), 0);
    });
}

#[test]
fn response_rules_edit_headers_status_and_can_deny() {
    rt::block_on(async {
        let b = backend(|s| {
            if s.head.starts_with("GET /leak") {
                b"HTTP/1.1 200 OK\r\nX-Debug: internal\r\ncontent-length: 6\r\n\r\nsecret".to_vec()
            } else {
                b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.1\r\ncontent-length: 2\r\n\r\nok".to_vec()
            }
        });
        let cfg = with_rules(
            b.addr,
            "    http_response:\n      - \"del-header Server\"\n      - \"set-header X-Frame-Options DENY\"\n      - \"deny if { res.hdr(x-debug) -m found }\"\n      - \"set-status 203 if { path /ok }\"\n",
        );
        let p = proxy(&cfg, HttpOptions::default());
        let (ok, leak) = client(move || {
            (
                one(p, b"GET /ok HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap(),
                one(p, b"GET /leak HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap(),
            )
        })
        .await;
        assert_eq!(ok.status, 203);
        assert_eq!(ok.body, b"ok");
        assert_eq!(ok.header("server"), None);
        assert_eq!(ok.header("x-frame-options").as_deref(), Some("DENY"));
        assert_eq!(leak.status, 502, "http-response deny defaults to 502, as in HAProxy");
        assert!(!leak.body.windows(6).any(|w| w == b"secret"), "the denied body leaked");
    });
}

#[test]
fn rule_errors_name_file_and_line_and_all_are_reported() {
    let cfg = "sites:\n  a.test:\n    to: [\"127.0.0.1:1\"]\n    http_request:\n      - \"deny if no_such_acl\"\n      - \"frobnicate\"\n";
    let c = uniproxy_config::from_yaml(cfg, "site.yaml").unwrap();
    let err = match HttpService::build(&c, HttpOptions::default(), |a| match a {
        uniproxy_config::model::Address::Ip(sa) => Ok(*sa),
        o => Err(format!("{o:?}")),
    }) {
        Err(e) => e,
        Ok(_) => panic!("bad rules accepted"),
    };
    assert!(err.contains("site.yaml:5"), "{err}");
    assert!(err.contains("site.yaml:6"), "{err}");
    assert!(err.contains("no_such_acl"), "{err}");
}

#[test]
fn counter_fetches_see_the_route_backend_and_multi_line_response_headers_all_count() {
    rt::block_on(async {
        let b = backend(|_| b"HTTP/1.1 200 OK\r\nX-A: one\r\nX-A: two\r\ncontent-length: 2\r\n\r\nok".to_vec());
        let cfg = format!(
            "sites:\n  a.test:\n    routes:\n      - to: [\"{}\", \"127.0.0.1:9\"]\n        health: off\n        http_request:\n          - \"set-header X-Nbsrv %[nbsrv]\"\n          - \"set-header X-Thread %[thread]\"\n          - \"set-header X-Ver %[req.ver]\"\n        http_response:\n          - \"set-header X-Second-Seen yes if {{ shdr(x-a) two }}\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        // Round-robin may pick the dead server first; the retry goes to the live one.
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 200);
        assert_eq!(r.header("x-second-seen").as_deref(), Some("yes"), "shdr must try every line");
        let seen = b.seen.borrow();
        assert_eq!(seen[0].header("x-nbsrv").as_deref(), Some("2"));
        assert_eq!(seen[0].header("x-thread").as_deref(), Some("0"));
        assert_eq!(seen[0].header("x-ver").as_deref(), Some("1.1"));
    });
}

#[test]
fn stick_tables_track_and_limit_like_haproxy() {
    rt::block_on(async {
        let b = backend(|s| {
            if s.head.contains("/err") {
                b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n".to_vec()
            } else {
                ok("x")
            }
        });
        let cfg = format!(
            "stick_tables:\n  per_ip: {{ type: ip, size: 1k, expire: 1m, store: [\"http_req_rate(10s)\", \"http_err_cnt\", \"conn_cur\", \"gpc0\"] }}\nsites:\n  a.test:\n    to: [\"{}\"]\n    http_request:\n      - \"track-sc0 src table per_ip\"\n      - \"sc-inc-gpc0(0) if {{ path /mark }}\"\n      - \"deny status 429 if {{ sc0_http_req_rate gt 3 }}\"\n      - \"deny status 403 if {{ sc0_get_gpc0 ge 1 }} {{ path /secret }}\"\n      - \"set-header X-Rate %[sc0_http_req_rate]\"\n      - \"set-header X-Errs %[sc0_http_err_cnt]\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let r = client(move || {
            let get = |path: &str| one(p, format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n\r\n").as_bytes()).unwrap();
            let first = get("/err");
            let second = get("/a");
            let mark = get("/mark");
            let fourth = get("/secret");
            let fifth = get("/b");
            (first.status, second.status, mark.status, fourth.status, fifth.status)
        })
        .await;
        assert_eq!(r.0, 404);
        assert_eq!(r.1, 200);
        assert_eq!(r.2, 200, "/mark increments gpc0");
        assert_eq!(r.3, 429, "4th request in 10s: rate 4 > 3 (the rate check comes first)");
        assert_eq!(r.4, 429);
        let seen = b.seen.borrow();
        assert_eq!(seen.len(), 3);
        assert_eq!(seen[1].header("x-rate").as_deref(), Some("2"), "the tracked request counts itself");
        assert_eq!(seen[1].header("x-errs").as_deref(), Some("1"), "the earlier 404 was counted");
    });
}

#[test]
fn stick_table_config_errors_name_the_line() {
    let cfg = uniproxy_config::from_yaml(
        "stick_tables:\n  t: { type: ip, size: 10, store: [\"http_req_rate\", \"nosuch\"] }\nsites:\n  a.test:\n    to: [\"127.0.0.1:1\"]\n",
        "t.yaml",
    )
    .unwrap();
    let e = HttpService::build(&cfg, HttpOptions::default(), |a| match a {
        uniproxy_config::model::Address::Ip(sa) => Ok(*sa),
        o => Err(format!("{o:?}")),
    })
    .err()
    .expect("accepted");
    assert!(e.contains("t.yaml:2") && e.contains("http_req_rate") && e.contains("nosuch"), "{e}");
}

/// `reject` in an http-response rule (what `tcp-response content reject` becomes in a backend of
/// `mode http`): the client gets no answer, and its connection is closed.
#[test]
fn reject_in_http_response_sends_no_answer_and_closes_the_connection() {
    rt::block_on(async {
        let b = backend(|_| ok("backend"));
        let cfg = with_rules(b.addr, "    http_response:\n      - \"reject if { path /secret }\"\n");
        let p = proxy(&cfg, HttpOptions::default());
        let (open, fine) = client(move || {
            let mut s = connect(p);
            s.write_all(b"GET /secret HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            let closed_now = closed(&mut s);
            (closed_now, one(p, b"GET /open HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap())
        })
        .await;
        assert!(open, "a rejected response reaches the client: no answer, and the connection is closed");
        assert_eq!(fine.status, 200, "other requests are answered as before");
    });
}

/// What a rule writes where the length of a body stands goes to the client only if it is a length.
#[test]
fn a_length_that_a_rule_has_written_is_a_number_or_is_not_sent() {
    rt::block_on(async {
        let b = backend(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n".to_vec());
        let cfg = with_rules(b.addr, "    http_response:\n      - \"set-header Content-Length %[req.hdr(x-length)] if { req.hdr(x-length) -m found }\"\n");
        let p = proxy(&cfg, HttpOptions::default());
        for (said, sent) in [("77", Some("77")), ("5x", None), ("-1", None), ("99999999999999999999999", None), ("", Some("1234"))] {
            let line = if said.is_empty() { String::new() } else { format!("X-Length: {said}\r\n") };
            let r = client(move || {
                let (mut s, mut pending) = (connect(p), Vec::new());
                s.write_all(format!("HEAD / HTTP/1.1\r\nHost: a.test\r\n{line}\r\n").as_bytes()).unwrap();
                read_resp(&mut s, &mut pending, true).unwrap()
            })
            .await;
            assert_eq!((r.status, r.header("content-length").as_deref()), (200, sent), "{said}");
        }
    });
}
