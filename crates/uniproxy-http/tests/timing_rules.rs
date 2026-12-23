//! `normalize-uri`, `set-timeout`, `set-retries`, `disable-l7-retry`, `pause` and
//! `wait-for-body` over real sockets. The times are short (50 to 300 ms); the bounds on them are
//! generous, since CI machines are slow.

use crate::support;

use std::cell::Cell;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::{Duration, Instant};

use support::h2c::Client;
use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

/// Longer than what `wait-for-body` waits for, and than the window of an HTTP/2 stream.
const LONG: usize = 300_000;

/// A bound that a machine under load still meets.
const SLOW: Duration = Duration::from_secs(5);

fn cfg(backend: SocketAddr, rules: &str) -> String {
    format!("sites:\n  a.test:\n    to: [\"{backend}\"]\n    health: off\n{rules}")
}

/// The `http_request` list of a site, one rule per line.
fn req_rules(lines: &[&str]) -> String {
    let mut s = String::from("    http_request:\n");
    for l in lines {
        s.push_str(&format!("      - \"{l}\"\n"));
    }
    s
}

/// The `http_response` list of a site, one rule per line.
fn resp_rules(lines: &[&str]) -> String {
    let mut s = String::from("    http_response:\n");
    for l in lines {
        s.push_str(&format!("      - \"{l}\"\n"));
    }
    s
}

/// The request line the backend got for the last request.
fn target_seen(b: &Backend) -> String {
    let seen = b.seen.borrow();
    seen.last().expect("the backend saw a request").head.lines().next().unwrap().to_string()
}

#[test]
fn normalizers_rewrite_the_target_the_server_gets() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let rules = req_rules(&[
            "normalize-uri path-merge-slashes",
            "normalize-uri path-strip-dotdot",
            "normalize-uri path-strip-dot",
            "normalize-uri percent-decode-unreserved",
            "normalize-uri query-sort-by-name",
        ]);
        let p = proxy(&cfg(b.addr, &rules), HttpOptions::default());
        let r = client(move || one(p, b"GET /a//%62/../c/./d?z=1&a=%7A HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 200);
        assert_eq!(target_seen(&b), "GET /a/c/d?a=z&z=1 HTTP/1.1", "merge, dotdot, dot, decode, then sort");
    });
}

#[test]
fn a_strict_normalizer_refuses_the_request_with_400_before_the_server() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let rules = req_rules(&["normalize-uri percent-decode-unreserved strict"]);
        let p = proxy(&cfg(b.addr, &rules), HttpOptions::default());
        let bad = client(move || one(p, b"GET /%%36%36 HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(bad.status, 400);
        let good = client(move || one(p, b"GET /%61 HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(good.status, 200);
        assert_eq!(b.seen.borrow().len(), 1, "only the valid request reached the server");
        assert_eq!(target_seen(&b), "GET /a HTTP/1.1");
    });
}

/// What the normalizers leave of a confusing path is refused, wherever it comes from.
#[test]
fn a_path_that_stays_confusing_does_not_reach_the_server() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let site = proxy(&cfg(b.addr, &req_rules(&["normalize-uri path-strip-dotdot"])), HttpOptions::default());
        // The route's rules run after the route is chosen, and make `/%2e%2e/x` of this.
        let route = format!(
            "sites:\n  a.test:\n    routes:\n      - path: \"/*\"\n        to: [\"{}\"]\n        http_request: [\"normalize-uri percent-decode-unreserved\"]\n",
            b.addr
        );
        let route = proxy(&route, HttpOptions::default());
        client(move || {
            let get = |p, path: &str| one(p, format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n\r\n").as_bytes()).unwrap().status;
            assert_eq!(get(site, "/a/../b"), 200);
            assert_eq!(get(site, "/../b"), 400, "above the root");
            assert_eq!(get(site, "/%2e%2e/b"), 400, "not decoded, so not removed");
            assert_eq!(get(route, "/%61"), 200);
            assert_eq!(get(route, "/%2%65%2%65/x"), 400);
        })
        .await;
        assert_eq!(b.seen.borrow().len(), 2);
    });
}

#[test]
fn a_request_that_waited_keeps_its_id() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let rules = req_rules(&["set-header X-First %[unique-id]", "pause 20ms"]);
        let yaml = format!("{}    unique_id: {{ format: \"%[uuid()]\", header: x-id }}\n", cfg(b.addr, &rules));
        let p = proxy(&yaml, HttpOptions::default());
        client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        let seen = b.seen.borrow();
        assert_eq!(seen[0].header("x-first"), seen[0].header("x-id"));
        assert_eq!(seen[0].header("x-id").map(|id| id.len()), Some(36));
    });
}

/// More than the buffer holds arrives while the request is held.
#[test]
fn a_long_body_outlasts_a_pause() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let p = proxy(&cfg(b.addr, &req_rules(&["pause 100ms"])), HttpOptions::default());
        let r = client(move || {
            let mut req = format!("POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: {LONG}\r\n\r\n").into_bytes();
            req.resize(req.len() + LONG, b'x');
            one(p, &req).unwrap()
        })
        .await;
        assert_eq!((r.status, b.seen.borrow()[0].body.len()), (200, LONG));
    });
}

#[test]
fn pause_holds_the_request_and_the_rules_after_it_run() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let rules = req_rules(&["set-header X-Before yes", "pause 150ms", "set-header X-After yes"]);
        let p = proxy(&cfg(b.addr, &rules), HttpOptions::default());
        let started = Instant::now();
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        let took = started.elapsed();
        assert_eq!(r.status, 200);
        assert!(took >= Duration::from_millis(150), "held for the pause: {took:?}");
        assert!(took < SLOW, "not held for long: {took:?}");
        let seen = b.seen.borrow();
        assert_eq!(seen[0].header("x-before").as_deref(), Some("yes"));
        assert_eq!(seen[0].header("x-after").as_deref(), Some("yes"), "the rule after the pause ran");
    });
}

#[test]
fn a_pause_in_the_response_holds_the_answer() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let rules = resp_rules(&["set-header X-Resp yes", "pause 150ms", "set-header X-Late yes"]);
        let p = proxy(&cfg(b.addr, &rules), HttpOptions::default());
        let started = Instant::now();
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert!(started.elapsed() >= Duration::from_millis(150));
        assert_eq!(r.header("x-resp").as_deref(), Some("yes"));
        assert_eq!(r.header("x-late").as_deref(), Some("yes"), "the rule after the pause ran");
    });
}

#[test]
fn a_paused_request_does_not_hold_up_the_others() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let rules = req_rules(&["pause 2s if { req.hdr(x-slow) -m found }"]);
        let p = proxy(&cfg(b.addr, &rules), HttpOptions::default());
        // The slow request sits in its pause on a thread of its own.
        let slow = std::thread::spawn(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Slow: 1\r\n\r\n"));
        rt::sleep(Duration::from_millis(100)).await;
        let started = Instant::now();
        let fast = client(move || one(p, b"GET /f HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(fast.status, 200);
        assert!(started.elapsed() < Duration::from_millis(1500), "the other request was served during the pause");
        // Joined through `client`: a blocking join would stop the proxy's own loop.
        let slow = client(move || slow.join().unwrap()).await;
        assert_eq!(slow.unwrap().status, 200);
    });
}

#[test]
fn a_client_that_goes_away_during_a_pause_costs_no_server_request() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let rules = req_rules(&["pause 400ms"]);
        let p = proxy(&cfg(b.addr, &rules), HttpOptions::default());
        client(move || {
            let mut s = connect(p);
            s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            std::thread::sleep(Duration::from_millis(50));
            drop(s);
        })
        .await;
        rt::sleep(Duration::from_millis(800)).await;
        assert!(b.seen.borrow().is_empty(), "the request ended with its client");
    });
}

#[test]
fn set_timeout_tarpit_replaces_the_route_delay() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let rules = req_rules(&["set-timeout tarpit 100ms", "tarpit deny_status 429"]);
        let p = proxy(&cfg(b.addr, &rules), HttpOptions::default());
        let started = Instant::now();
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        let took = started.elapsed();
        assert_eq!(r.status, 429);
        assert!(took >= Duration::from_millis(100), "held for the set time: {took:?}");
        assert!(took < SLOW, "not the 5 s of the route: {took:?}");
    });
}

/// `set-timeout server`: for the head of the response in a request rule, and for the silences of
/// its body in a response rule.
#[test]
fn set_timeout_server_ends_the_wait_for_a_silent_server() {
    rt::block_on(async {
        // Announces more than it sends.
        let b = backend(|s| match s.head.starts_with("GET /part") {
            true => b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nabc".to_vec(),
            false => b"HTTP/1.1 200 OK\r\n".to_vec(), // the rest of the head never comes
        });
        let head = proxy(&cfg(b.addr, &req_rules(&["set-timeout server 100ms"])), HttpOptions::default());
        let body = proxy(&cfg(b.addr, &resp_rules(&["set-timeout server 100ms"])), HttpOptions::default());
        let started = Instant::now();
        client(move || {
            assert_eq!(one(head, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").map(|r| r.status), Some(504));
            let mut s = connect(body);
            s.write_all(b"GET /part HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            let mut all = Vec::new();
            let _ = s.read_to_end(&mut all); // cut off: an end, or a reset
            assert!(all.ends_with(b"abc"), "{}", String::from_utf8_lossy(&all));
        })
        .await;
        assert!(started.elapsed() < SLOW, "not the 30 s and more of the route");
    });
}

/// A backend that answers 503 to its first request and 200 after.
fn first_503() -> Backend {
    let n = Rc::new(Cell::new(0u32));
    backend(move |_| {
        let k = n.get();
        n.set(k + 1);
        if k == 0 {
            b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\r\n".to_vec()
        } else {
            ok("y")
        }
    })
}

/// Two servers in order: the first answers its first request with 503, the second with 200.
/// The route retries 503 on the second (`balance: first` tries them in the order given).
fn two_servers(rules: &str) -> (SocketAddr, Backend, Backend) {
    let first = first_503();
    let second = backend(|_| ok("y"));
    let yaml = format!(
        "sites:\n  a.test:\n    to: [\"{}\", \"{}\"]\n    health: off\n    balance: first\n    retries: 2\n    retry_on: [503]\n{rules}",
        first.addr, second.addr
    );
    (proxy(&yaml, HttpOptions::default()), first, second)
}

#[test]
fn set_retries_replaces_the_route_count() {
    rt::block_on(async {
        let (p, first, second) = two_servers(&req_rules(&["set-retries 0"]));
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 503, "the rule allows no retry");
        assert_eq!((first.seen.borrow().len(), second.seen.borrow().len()), (1, 0));

        let (p, first, second) = two_servers("");
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 200, "the route's own retry answers");
        assert_eq!((first.seen.borrow().len(), second.seen.borrow().len()), (1, 1));
    });
}

#[test]
fn disable_l7_retry_keeps_a_503_from_being_retried() {
    rt::block_on(async {
        let (p, first, second) = two_servers(&req_rules(&["disable-l7-retry"]));
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 503);
        assert_eq!((first.seen.borrow().len(), second.seen.borrow().len()), (1, 0));
    });
}

#[test]
fn wait_for_body_answers_408_when_the_body_does_not_come() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let rules = req_rules(&["wait-for-body time 200ms"]);
        let p = proxy(&cfg(b.addr, &rules), HttpOptions::default());
        let started = Instant::now();
        let r = client(move || {
            let mut s = connect(p);
            s.write_all(b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 10\r\n\r\n").unwrap();
            let mut rest = Vec::new();
            read_resp(&mut s, &mut rest, false).unwrap()
        })
        .await;
        let took = started.elapsed();
        assert_eq!(r.status, 408);
        assert!(took >= Duration::from_millis(200), "waited for the time: {took:?}");
        assert!(took < SLOW, "{took:?}");
        assert!(b.seen.borrow().is_empty());
    });
}

#[test]
fn wait_for_body_sees_the_body_it_waited_for() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let rules = req_rules(&["wait-for-body time 2s at-least 4", "set-header X-Body %[req.body]"]);
        let p = proxy(&cfg(b.addr, &rules), HttpOptions::default());
        let r = client(move || {
            let mut s = connect(p);
            s.write_all(b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 6\r\n\r\nab").unwrap();
            std::thread::sleep(Duration::from_millis(50));
            s.write_all(b"cdef").unwrap();
            let mut rest = Vec::new();
            read_resp(&mut s, &mut rest, false).unwrap()
        })
        .await;
        assert_eq!(r.status, 200);
        assert_eq!(b.seen.borrow()[0].header("x-body").as_deref(), Some("abcdef"), "`at-least` hides nothing that is here");
    });
}

#[test]
fn wait_for_body_waits_for_a_chunked_body() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let rules = req_rules(&["wait-for-body time 2s at-least 4", "set-header X-Body %[req.body]"]);
        let p = proxy(&cfg(b.addr, &rules), HttpOptions::default());
        let r = client(move || {
            let mut s = connect(p);
            s.write_all(b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n").unwrap();
            std::thread::sleep(Duration::from_millis(50));
            s.write_all(b"2\r\ncd\r\n0\r\n\r\n").unwrap();
            let mut rest = Vec::new();
            read_resp(&mut s, &mut rest, false).unwrap()
        })
        .await;
        assert_eq!(r.status, 200);
        assert_eq!(b.seen.borrow()[0].header("x-body").as_deref(), Some("abcd"));
    });
}

#[test]
fn wait_for_body_does_not_wait_when_there_is_no_body() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let rules = req_rules(&["wait-for-body time 5s"]);
        let p = proxy(&cfg(b.addr, &rules), HttpOptions::default());
        let started = Instant::now();
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 200);
        assert!(started.elapsed() < Duration::from_secs(4), "a GET has no body to wait for");
    });
}

#[test]
fn wait_for_body_works_over_http2() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let rules = req_rules(&["wait-for-body time 2s at-least 4", "set-header X-Body %[req.body]"]);
        let p = proxy(&cfg(b.addr, &rules), HttpOptions::default());
        let r = client(move || {
            let mut c = Client::connect(p);
            let sid = c.send("POST", "a.test", "/", &[], Some(b"abcd"));
            c.read(sid)
        })
        .await;
        assert_eq!(r.status, 200);
        assert_eq!(b.seen.borrow()[0].header("x-body").as_deref(), Some("abcd"));
    });
}

/// Without `at-least` the rules wait for the whole body, but not for more than 32 KiB: a longer
/// one goes on when those are here, and arrives whole.
#[test]
fn wait_for_body_lets_a_long_body_pass() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let rules = req_rules(&["wait-for-body time 5s", "set-header X-Seen %[req.body_len]"]);
        let p = proxy(&cfg(b.addr, &rules), HttpOptions::default());
        let started = Instant::now();
        let (h1, h2) = client(move || {
            let mut req = format!("POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: {LONG}\r\n\r\n").into_bytes();
            req.resize(req.len() + LONG, b'x');
            let h1 = one(p, &req).unwrap().status;
            let mut c = Client::connect(p);
            let sid = c.send("POST", "a.test", "/", &[], Some(&vec![b'x'; LONG]));
            (h1, c.read(sid).status)
        })
        .await;
        assert_eq!((h1, h2), (200, 200));
        assert!(started.elapsed() < SLOW, "nobody waited for the time to pass");
        for seen in b.seen.borrow().iter() {
            assert_eq!(seen.body.len(), LONG);
            let shown: usize = seen.header("x-seen").unwrap().parse().unwrap();
            assert!(shown >= 32 * 1024, "{shown}");
        }
    });
}

#[test]
fn an_http2_client_that_goes_away_during_a_pause_costs_no_server_request() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let rules = req_rules(&["pause 400ms"]);
        let p = proxy(&cfg(b.addr, &rules), HttpOptions::default());
        client(move || {
            let mut c = Client::connect(p);
            c.send("GET", "a.test", "/", &[], None);
            std::thread::sleep(Duration::from_millis(50));
            drop(c);
        })
        .await;
        rt::sleep(Duration::from_millis(800)).await;
        assert!(b.seen.borrow().is_empty(), "the stream ended with its connection");
    });
}
