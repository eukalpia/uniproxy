//! `retry_on` (HAProxy `retry-on`), `retries` and `redispatch` on HTTP/1 routes, end to end.

use crate::support;

use std::io::Write;

use std::io::Read;
use std::net::{SocketAddr, TcpListener as StdListener};

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

fn opts() -> HttpOptions {
    HttpOptions::default()
}

fn status_503(body: &str) -> Vec<u8> {
    format!("HTTP/1.1 503 Service Unavailable\r\ncontent-length: {}\r\n\r\n{body}", body.len()).into_bytes()
}

/// A backend that accepts connections and closes them before answering.
fn closing_backend() -> SocketAddr {
    let l = StdListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let mut s = s;
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            drop(s);
        }
    });
    addr
}

/// `first` picks the first server while it is usable, so the order of `to:` is the order tried.
fn two(first: &str, second: SocketAddr, extra: &str) -> String {
    format!("sites:\n  a.test:\n    to: [\"{first}\", \"{second}\"]\n    balance: first\n    health: off\n{extra}")
}

fn get() -> Vec<u8> {
    b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec()
}

#[test]
fn retry_on_503_moves_the_request_to_the_next_server() {
    rt::block_on(async {
        let b0 = backend(|_| status_503("b0"));
        let b1 = backend(|_| ok("b1"));
        let p = proxy(&two(&b0.addr.to_string(), b1.addr, "    retry_on: [503]\n"), opts());
        let r = client(move || one(p, &get()).unwrap()).await;
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"b1");
        assert_eq!(b0.seen.borrow().len(), 1, "the first server saw the request once");
    });
}

#[test]
fn without_retry_on_a_503_is_passed_through() {
    rt::block_on(async {
        let b0 = backend(|_| status_503("b0"));
        let b1 = backend(|_| ok("b1"));
        let p = proxy(&two(&b0.addr.to_string(), b1.addr, ""), opts());
        let r = client(move || one(p, &get()).unwrap()).await;
        assert_eq!(r.status, 503);
        assert_eq!(r.body, b"b0");
        assert_eq!(b1.seen.borrow().len(), 0);
    });
}

#[test]
fn retries_zero_stops_status_retries() {
    rt::block_on(async {
        let b0 = backend(|_| status_503("b0"));
        let b1 = backend(|_| ok("b1"));
        let p = proxy(&two(&b0.addr.to_string(), b1.addr, "    retry_on: [503]\n    retries: 0\n"), opts());
        let r = client(move || one(p, &get()).unwrap()).await;
        assert_eq!(r.status, 503);
    });
}

#[test]
fn a_small_post_body_is_replayed_as_haproxy_does_for_a_buffered_request() {
    rt::block_on(async {
        let b0 = backend(|_| status_503("b0"));
        let b1 = backend(|_| ok("b1"));
        let p = proxy(&two(&b0.addr.to_string(), b1.addr, "    retry_on: [503]\n"), opts());
        let r = client(move || {
            one(p, b"POST /x HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\n\r\nhello").unwrap()
        })
        .await;
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"b1");
        assert_eq!(b1.seen.borrow()[0].body, b"hello", "the replayed request carries the body");
    });
}

#[test]
fn a_chunked_body_is_replayed_only_when_all_of_it_is_here() {
    const HEAD: &[u8] = b"POST /x HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n";
    rt::block_on(async {
        let b0 = backend(|_| status_503("b0"));
        let b1 = backend(|_| ok("b1"));
        let p = proxy(&two(&b0.addr.to_string(), b1.addr, "    retry_on: [503]\n"), opts());
        let r = client(move || one(p, &[HEAD, b"2\r\nhe\r\n3;x\r\nllo\r\n0\r\n\r\n"].concat()).unwrap()).await;
        assert_eq!(r.status, 200);
        assert_eq!(b1.seen.borrow()[0].body, b"hello", "the replayed request carries the body");
    });
    rt::block_on(async {
        let b0 = backend(|_| status_503("b0"));
        let b1 = backend(|_| ok("b1"));
        let p = proxy(&two(&b0.addr.to_string(), b1.addr, "    retry_on: [503]\n"), opts());
        let r = client(move || {
            let mut s = connect(p);
            s.write_all(&[HEAD, b"5\r\nhello\r\n"].concat()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(30));
            s.write_all(b"0\r\n\r\n").unwrap();
            read_resp(&mut s, &mut Vec::new(), false).unwrap()
        })
        .await;
        assert_eq!(r.status, 503, "a body that was streamed cannot be sent again");
        assert_eq!(b1.seen.borrow().len(), 0);
    });
}

#[test]
fn empty_response_is_retried_only_when_asked() {
    rt::block_on(async {
        let dead = closing_backend();
        let live = backend(|_| ok("live"));
        let with = proxy(&two(&dead.to_string(), live.addr, "    retry_on: [empty-response]\n"), opts());
        let without = proxy(&two(&dead.to_string(), live.addr, ""), opts());
        let (a, b) = client(move || (one(with, &get()).unwrap(), one(without, &get()).unwrap())).await;
        assert_eq!(a.status, 200);
        assert_eq!(a.body, b"live");
        assert_eq!(b.status, 502, "without empty-response an empty answer is a 502");
    });
}

#[test]
fn retry_on_none_turns_off_connection_failure_retries_too() {
    rt::block_on(async {
        let live = backend(|_| ok("live"));
        let p = proxy(&two("127.0.0.1:1", live.addr, "    retry_on: none\n"), opts());
        let r = client(move || one(p, &get()).unwrap()).await;
        assert_eq!(r.status, 503, "retry-on none: a refused connect is final");
    });
}


/// Like `support::proxy`, but starts the health checks as `main` does (the test harness has
/// none), so a server that refuses connections is marked down.
fn proxy_with_health(yaml: &str) -> SocketAddr {
    use uniproxy_config::model::Address;
    use uniproxy_http::{HttpService, Worker, serve_http};
    let cfg = uniproxy_config::from_yaml(yaml, "t.yaml").unwrap();
    let svc = HttpService::build(&cfg, opts(), |a| match a {
        Address::Ip(sa) => Ok(*sa),
        other => Err(format!("{other:?}")),
    })
    .unwrap();
    for (pool, h) in svc.health_tasks() {
        rt::spawn(uniproxy_core::health::run_checks(pool, h));
    }
    let l = rt::TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    let w = std::rc::Rc::new(Worker::new(std::sync::Arc::new(svc), 0, None));
    rt::spawn(serve_http(uniproxy_rt::LocalAccept::Own(l), w));
    addr
}

/// Two servers with cookies: `dead` refuses connections (checks off, so it stays "up"),
/// `alive` answers. The cookie names the server given by `dead_cfg` (extra server keys).
fn cookie_pair(live: SocketAddr, site_extra: &str, dead_cfg: &str) -> String {
    format!(
        "sites:\n  a.test:\n    to:\n      - addr: \"127.0.0.1:1\"\n        cookie: dead\n{dead_cfg}      - addr: \"{live}\"\n        cookie: alive\n    balance: round-robin\n{site_extra}    cookie: {{ name: SRV }}\n"
    )
}

fn with_dead_cookie(cookie: &str) -> Vec<u8> {
    format!("GET / HTTP/1.1\r\nHost: a.test\r\nCookie: SRV={cookie}\r\n\r\n").into_bytes()
}

#[test]
fn a_cookie_for_a_down_server_is_ignored_and_load_balancing_picks_another() {
    rt::block_on(async {
        let live = backend(|_| ok("live"));
        // Health checks mark the refusing server down within a few tens of milliseconds.
        let cfg = cookie_pair(live.addr, "    health: { every: 20ms, timeout: 100ms, rise: 1, fall: 1 }\n", "");
        let p = proxy_with_health(&cfg);
        let r = client(move || {
            std::thread::sleep(std::time::Duration::from_millis(400));
            one(p, &with_dead_cookie("dead")).unwrap()
        })
        .await;
        assert_eq!(r.status, 200, "down cookie server is ignored, not a 503");
        assert_eq!(r.body, b"live");
        assert_eq!(r.header("set-cookie").as_deref(), Some("SRV=alive; path=/"));
    });
}

#[test]
fn without_redispatch_retries_stay_on_the_cookie_server() {
    rt::block_on(async {
        let live = backend(|_| ok("live"));
        let p = proxy(&cookie_pair(live.addr, "    health: off\n", ""), opts());
        let r = client(move || one(p, &with_dead_cookie("dead")).unwrap()).await;
        assert_eq!(r.status, 503, "the refused cookie server keeps all the retries");
        assert_eq!(live.seen.borrow().len(), 0);
    });
}

#[test]
fn redispatch_true_moves_the_last_retry_to_another_server() {
    rt::block_on(async {
        let live = backend(|_| ok("live"));
        let p = proxy(&cookie_pair(live.addr, "    health: off\n    redispatch: true\n", ""), opts());
        let r = client(move || one(p, &with_dead_cookie("dead")).unwrap()).await;
        assert_eq!(r.status, 200, "with retries 3 the default interval -1 redispatches on the 3rd retry");
        assert_eq!(r.body, b"live");
    });
}

#[test]
fn redispatch_interval_one_moves_on_the_first_retry() {
    rt::block_on(async {
        let live = backend(|_| ok("live"));
        let p = proxy(&cookie_pair(live.addr, "    health: off\n    redispatch: 1\n    retries: 1\n", ""), opts());
        let r = client(move || one(p, &with_dead_cookie("dead")).unwrap()).await;
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"live");
    });
}

#[test]
fn persist_keeps_sending_to_a_down_cookie_server() {
    rt::block_on(async {
        let live = backend(|_| ok("live"));
        let cfg = cookie_pair(
            live.addr,
            "    health: { every: 20ms, timeout: 100ms, rise: 1, fall: 1 }\n    persist: true\n",
            "",
        );
        let p = proxy_with_health(&cfg);
        let r = client(move || {
            std::thread::sleep(std::time::Duration::from_millis(400));
            one(p, &with_dead_cookie("dead")).unwrap()
        })
        .await;
        assert_eq!(r.status, 503, "persist: the request is still sent to the down server, which refuses it");
    });
}

/// A single server that refuses: each retry on it waits `min(1s, connect)` first, as HAProxy does.
#[test]
fn a_retry_on_the_only_server_waits_for_the_connect_timeout() {
    rt::block_on(async {
        let cfg = "sites:\n  a.test:\n    to: [\"127.0.0.1:1\"]\n    health: off\n    retries: 2\n    timeouts: { connect: 300ms }\n";
        let p = proxy(cfg, opts());
        let started = std::time::Instant::now();
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        let took = started.elapsed();
        assert_eq!(r.status, 503);
        assert!(took >= std::time::Duration::from_millis(550), "two waits of 300ms before giving up: {took:?}");
    });
}

/// The wait is not a sleep that holds the client's exchange: a client that leaves ends it at once.
#[test]
fn a_client_that_leaves_during_the_retry_wait_ends_the_wait() {
    let lines = support::log_lines("%ST %ts %Tt", "    to: [\"127.0.0.1:1\"]\n    health: off\n    retries: 10\n", 1, |p| {
        let mut s = connect(p);
        s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(150));
        drop(s);
    });
    // Ten waits of 1s would take 10s: the exchange ends with the client, at about 150ms.
    let fields: Vec<&str> = lines[0].split(' ').collect();
    assert_eq!(fields[1], "CC", "the client has gone: {}", lines[0]);
    let total: u64 = fields[2].parse().unwrap();
    assert!(total < 1000, "the retry wait ended with the client: {}", lines[0]);
}
