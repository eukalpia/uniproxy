//! Every rule of the route that serves a request has run, on what the server gets: also when a rule
//! had to wait, and when the client names the host in another place than usual.

use crate::support;

use std::io::Write;
use std::net::SocketAddr;
use std::time::Duration;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

/// The sha-crypt hash of "foobar": it is checked beside the event loop, so the request waits.
const HASH: &str = "$6$bbe605c2cce4c642$BiBOywFAm9kdv6ZPpj2GaKVqeh/.c21pf1uFBaq.e59KEE2Ej74iJleXaLXURYV6uh5LF4K7dDc4vtRtPiiKB/";

/// Two routes: the first rewrites the path, then waits, then refuses; the last has one rule of its own.
fn two_routes(first: SocketAddr, last: SocketAddr, waits: &str) -> String {
    format!(
        "userlists:\n  staff:\n    ann: {{ password: \"{HASH}\" }}\n\
         sites:\n  a.test:\n    routes:\n\
         \x20     - path: /api/*\n        to: [\"{first}\"]\n        health: off\n        http_request:\n\
         \x20         - 'replace-path /api(/.*) \\1'\n          - '{waits}'\n          - 'deny deny_status 403'\n\
         \x20     - to: [\"{last}\"]\n        health: off\n        http_request:\n\
         \x20         - 'deny deny_status 418'\n"
    )
}

#[test]
fn a_request_that_waited_goes_on_with_the_rules_of_its_route() {
    rt::block_on(async {
        for waits in ["pause 20ms", "auth realm x unless { http_auth(staff) }", "wait-for-body time 30ms no-fail"] {
            let (first, last) = (backend(|_| ok("first")), backend(|_| ok("last")));
            let p = proxy(&two_routes(first.addr, last.addr, waits), HttpOptions::default());
            let request = b"POST /api/x HTTP/1.1\r\nhost: a.test\r\nauthorization: Basic YW5uOndyb25n\r\ncontent-length: 2\r\n\r\nhi";
            let status = client(move || one(p, request).unwrap().status).await;
            let expected = if waits.starts_with("auth") { 401 } else { 403 };
            assert_eq!(status, expected, "{waits}");
            assert!(first.seen.borrow().is_empty() && last.seen.borrow().is_empty(), "{waits}");
        }
    });
}

#[test]
fn the_route_is_chosen_once_although_its_condition_changes_during_a_wait() {
    rt::block_on(async {
        let (first, last) = (backend(|_| ok("first")), backend(|_| ok("last")));
        // The condition holds in about half of the evaluations; the rule before the pause marks its route.
        let yaml = format!(
            "sites:\n  a.test:\n    routes:\n\
             \x20     - if: \"{{ rand(2) 0 }}\"\n        to: [\"{}\"]\n        health: off\n        http_request: [\"set-header X-Route first\", \"pause 5ms\"]\n\
             \x20     - to: [\"{}\"]\n        health: off\n        http_request: [\"set-header X-Route last\", \"pause 5ms\"]\n",
            first.addr, last.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        client(move || (0..40).for_each(|_| assert_eq!(one(p, b"GET / HTTP/1.1\r\nhost: a.test\r\n\r\n").unwrap().status, 200))).await;
        for (b, name) in [(&first, "first"), (&last, "last")] {
            assert!(b.seen.borrow().iter().all(|s| s.header("x-route").as_deref() == Some(name)), "{name}");
        }
        assert_eq!(first.seen.borrow().len() + last.seen.borrow().len(), 40);
    });
}

#[test]
fn the_rules_see_the_host_of_an_absolute_target_without_a_host_field() {
    rt::block_on(async {
        let b = backend(|_| ok("in"));
        let yaml = format!("sites:\n  \"*\":\n    http_request: [\"deny if {{ hdr(host) -i admin.test }}\"]\n    to: [\"{}\"]\n    health: off\n", b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        let ask = |target: &'static str| client(move || one(p, format!("GET {target} HTTP/1.0\r\nx-a: b\r\n\r\n").as_bytes()).unwrap().status);
        assert_eq!(ask("http://admin.test/").await, 403);
        assert_eq!(ask("http://ADMIN.test/").await, 403);
        assert_eq!(ask("http://other.test/").await, 200);
        let seen = b.seen.borrow();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].header("host").as_deref(), Some("other.test"));
        assert_eq!(seen[0].head.to_ascii_lowercase().matches("\r\nhost:").count(), 1, "{}", seen[0].head);
    });
}

#[test]
fn what_comes_while_a_rule_waits_for_the_body_is_not_lost() {
    rt::block_on(async {
        let b = backend(|s| ok(&String::from_utf8_lossy(&s.body)));
        let yaml = format!("sites:\n  a.test:\n    http_request: [\"wait-for-body time 200ms no-fail\"]\n    to: [\"{}\"]\n    health: off\n", b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        let answers = client(move || {
            let (mut s, mut pending) = (connect(p), Vec::new());
            s.write_all(b"POST /one HTTP/1.1\r\nhost: a.test\r\ncontent-length: 12\r\n\r\n").unwrap();
            // Two of the pieces come during the wait, the others after it.
            for piece in ["abc", "def", "ghi", "jkl"] {
                std::thread::sleep(Duration::from_millis(80));
                s.write_all(piece.as_bytes()).unwrap();
            }
            let first = read_resp(&mut s, &mut pending, false).unwrap();
            s.write_all(b"POST /two HTTP/1.1\r\nhost: a.test\r\ncontent-length: 3\r\n\r\nend").unwrap();
            [first, read_resp(&mut s, &mut pending, false).unwrap()]
        })
        .await;
        let bodies = answers.map(|r| (r.status, String::from_utf8(r.body).unwrap()));
        assert_eq!(bodies, [(200, "abcdefghijkl".into()), (200, "end".into())]);
    });
}
