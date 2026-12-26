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
        let without = proxy(&two(&dead.to_string(), live.addr, "    retry_on: [conn-failure]\n"), opts());
        let (a, b) = client(move || (one(with, &get()).unwrap(), one(without, &get()).unwrap())).await;
        assert_eq!(a.status, 200);
        assert_eq!(a.body, b"live");
        assert_eq!(b.status, 502, "without empty-response an empty answer is a 502");
    });
}

/// Nothing tells whether the server that has died acted on the request: only one that changes nothing goes
/// to another server by itself.
#[test]
fn a_get_survives_the_death_of_its_server_and_a_post_is_not_done_twice() {
    rt::block_on(async {
        for (method, rest, status) in [
            ("GET", "\r\n", 200),
            ("HEAD", "\r\n", 200),
            ("OPTIONS", "\r\n", 200),
            ("POST", "content-length: 2\r\n\r\nhi", 502),
            ("PUT", "content-length: 2\r\n\r\nhi", 502),
            ("DELETE", "\r\n", 502),
        ] {
            let live = backend(|_| ok("live"));
            let p = proxy(&two(&closing_backend().to_string(), live.addr, ""), opts());
            let request = format!("{method} / HTTP/1.1\r\nHost: a.test\r\n{rest}");
            let got = client(move || {
                let mut s = connect(p);
                s.write_all(request.as_bytes()).unwrap();
                read_resp(&mut s, &mut Vec::new(), method == "HEAD").unwrap().status
            })
            .await;
            assert_eq!((got, live.seen.borrow().len()), (status, usize::from(status == 200)), "{method}");
        }
    });
}

/// A request may be what ends its server: without being told to, it is sent to one more and not to all.
#[test]
fn a_request_that_ends_servers_is_repeated_once() {
    let dying = || {
        let l = StdListener::bind("127.0.0.1:0").unwrap();
        let (addr, asked) = (l.local_addr().unwrap(), std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)));
        let count = asked.clone();
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                if std::io::Read::read(&mut s, &mut [0; 1024]).is_ok_and(|n| n > 0) {
                    count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            }
        });
        (addr, asked)
    };
    rt::block_on(async {
        for (servers, extra, times) in [(3, "", 2), (1, "", 2), (3, "    retry_on: [empty-response]\n", 4)] {
            let all: Vec<_> = (0..servers).map(|_| dying()).collect();
            let list: Vec<String> = all.iter().map(|(addr, _)| format!("\"{addr}\"")).collect();
            let p = proxy(&format!("sites:\n  a.test:\n    to: [{}]\n    health: off\n    timeouts: {{ connect: 50ms }}\n{extra}", list.join(", ")), opts());
            assert_eq!(client(move || one(p, &get()).unwrap()).await.status, 502);
            let asked: usize = all.iter().map(|(_, n)| n.load(std::sync::atomic::Ordering::SeqCst)).sum();
            assert_eq!(asked, times, "{servers} servers, {extra:?}");
        }
    });
}

/// All servers of a site are started again at the same time, or its only one.
#[test]
fn a_request_waits_for_servers_that_are_all_starting() {
    rt::block_on(async {
        let addr = || StdListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        for servers in [vec![addr()], vec![addr(), addr()]] {
            let back = *servers.last().unwrap();
            let list: Vec<String> = servers.iter().map(|s| format!("\"{s}\"")).collect();
            let p = proxy(&format!("sites:\n  a.test:\n    to: [{}]\n    balance: first\n    health: off\n    timeouts: {{ connect: 400ms }}\n", list.join(", ")), opts());
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(150));
                for mut s in StdListener::bind(back).unwrap().incoming().flatten() {
                    let _ = std::io::Read::read(&mut s, &mut [0; 1024]);
                    let _ = s.write_all(&ok("back"));
                }
            });
            let r = client(move || one(p, &get()).unwrap()).await;
            assert_eq!((r.status, r.body.as_slice()), (200, &b"back"[..]), "{servers:?}");
        }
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

#[test]
fn retried_status_and_junk_responses_report_to_passive_health() {
    rt::block_on(async {
        for (mode, bad_reply) in [
            ("503", status_503("bad")),
            ("junk-response", b"NOT-HTTP\r\n\r\n".to_vec()),
        ] {
            let b0 = backend(move |s| {
                if s.head.starts_with("GET /up ") {
                    ok("up")
                } else {
                    bad_reply.clone()
                }
            });
            let b1 = backend(|_| ok("b1"));
            let yaml = format!(
                "sites:\n  a.test:\n    balance: first\n    health: {{ path: /up, every: 1h }}\n    retry_on: [{mode}]\n    to:\n      - {{ addr: \"{}\", check: {{ observe: layer7, error_limit: 1, on_error: mark-down }} }}\n      - {{ addr: \"{}\", backup: true }}\n",
                b0.addr, b1.addr
            );
            let svc = service(&yaml, opts());
            check_servers(&svc);
            let p = front(&svc, None);
            let (r1, r2) = client(move || {
                std::thread::sleep(std::time::Duration::from_millis(200));
                let r1 = one(p, &get()).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(200));
                let r2 = one(p, &get()).unwrap();
                (r1, r2)
            })
            .await;
            assert_eq!((r1.status, r2.status), (200, 200), "{mode}");
            let app_hits = b0.seen.borrow().iter().filter(|s| !s.head.starts_with("GET /up ")).count();
            assert_eq!(app_hits, 1, "{mode}: b0 should be marked down after the retried failure");
            let b1_hits = b1.seen.borrow().iter().filter(|s| !s.head.starts_with("GET /up ")).count();
            assert_eq!(b1_hits, 2, "{mode}");
        }
    });
}

#[test]
fn non_idempotent_post_is_not_retried_under_default_conn_failure_or_disable_l7_retry() {
    rt::block_on(async {
        let dead = closing_backend();
        let live = backend(|_| ok("live"));
        let default_p = proxy(&two(&dead.to_string(), live.addr, ""), opts());
        let disabled_p = proxy(
            &two(
                &dead.to_string(),
                live.addr,
                "    retry_on: [empty-response]\n    http_request: [\"disable-l7-retry\"]\n",
            ),
            opts(),
        );
        let post = b"POST /pay HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4\r\n\r\n100$";
        let (a, b) = client(move || (one(default_p, post).unwrap(), one(disabled_p, post).unwrap())).await;
        assert_eq!((a.status, b.status), (502, 502));
        assert_eq!(live.seen.borrow().len(), 0);
    });
}
