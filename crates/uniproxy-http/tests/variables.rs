//! Variables of rules (configuration.txt 2.8) over real sockets: what a request sets is there for
//! the rules on its response, what a connection sets for its next requests.

use crate::support;

use std::io::Write;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

/// The usual way to answer CORS requests: the response rules do not see the request's `Origin`
/// in every proxy, so it is kept in a variable.
#[test]
fn the_response_rules_see_what_the_request_rules_set() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let cfg = format!(
            "sites:\n  a.test:\n    http_request:\n      - \"set-var(txn.origin) req.hdr(origin)\"\n      - \"set-var(req.gone) str(x)\"\n    http_response:\n      - \"set-header Access-Control-Allow-Origin %[var(txn.origin)] if {{ var(txn.origin) -m found }}\"\n      - \"set-header X-Request-Scope yes if {{ var(req.gone) -m found }}\"\n      - \"set-var(res.n) int(7)\"\n    http_after_response:\n      - \"set-header X-After %[var(txn.origin)]/%[var(res.n)]\"\n    routes:\n      - path: /*\n        to: [\"{}\"]\n        http_request:\n          - \"set-var(txn.route) str(all)\"\n        http_response:\n          - \"set-header X-Route %[var(txn.route)]\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let (with, without) = client(move || {
            let with = one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\nOrigin: https://b.test\r\n\r\n").unwrap();
            (with, one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap())
        })
        .await;
        assert_eq!(with.header("access-control-allow-origin").as_deref(), Some("https://b.test"));
        assert_eq!(with.header("x-route").as_deref(), Some("all"));
        assert_eq!(with.header("x-after").as_deref(), Some("https://b.test/7"));
        assert_eq!(with.header("x-request-scope"), None, "`req.` ends with the request");
        assert_eq!(without.header("access-control-allow-origin"), None, "nothing is left from another request");
    });
}

#[test]
fn a_session_variable_lasts_as_long_as_the_connection() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let cfg = format!(
            "sites:\n  a.test:\n    to: [\"{}\"]\n    http_request:\n      - \"set-var(sess.user) req.hdr(x-user) if {{ req.hdr(x-user) -m found }}\"\n      - \"set-var(proc.last) req.hdr(x-user) if {{ req.hdr(x-user) -m found }}\"\n      - \"set-header X-Seen %[var(sess.user,none)]/%[var(proc.last,none)]\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        client(move || {
            let (mut s, mut rest) = (connect(p), Vec::new());
            for head in ["X-User: ann\r\n", "", "X-User: bob\r\n", ""] {
                s.write_all(format!("GET / HTTP/1.1\r\nHost: a.test\r\n{head}\r\n").as_bytes()).unwrap();
                assert_eq!(read_resp(&mut s, &mut rest, false).unwrap().status, 200);
            }
            one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
        })
        .await;
        let seen: Vec<_> = b.seen.borrow().iter().map(|s| s.header("x-seen").unwrap()).collect();
        assert_eq!(seen, ["ann/ann", "ann/ann", "bob/bob", "bob/bob", "none/bob"]);
    });
}

/// A refusal is an answer too: the rules after it know why.
#[test]
fn the_rules_after_a_refusal_see_the_variables() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let cfg = format!(
            "sites:\n  a.test:\n    to: [\"{}\"]\n    http_request:\n      - \"set-var(txn.why) str(blocked)\"\n      - \"deny status 403\"\n    http_after_response:\n      - \"set-header X-Why %[var(txn.why)]\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!((r.status, r.header("x-why").as_deref()), (403, Some("blocked")));
    });
}
