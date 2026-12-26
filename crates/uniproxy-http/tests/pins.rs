//! `use_server`, `force_persist` and `ignore_persist` on HTTP routes, end to end.

use crate::support;

use std::net::SocketAddr;

use support::*;
use uniproxy_config::model::Address;
use uniproxy_http::{HttpOptions, HttpService, Worker, serve_http};
use uniproxy_rt as rt;

fn opts() -> HttpOptions {
    HttpOptions::default()
}

/// Like `support::proxy`, with the health checks running, as in `main`.
fn proxy_with_health(yaml: &str) -> SocketAddr {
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

const ADMIN_ACL: &str = "    acls:\n      admin: \"hdr(x-admin) -m found\"\n";

fn get(extra: &str) -> Vec<u8> {
    format!("GET / HTTP/1.1\r\nHost: a.test\r\n{extra}\r\n").into_bytes()
}

#[test]
fn use_server_sends_matching_requests_to_the_named_backend() {
    rt::block_on(async {
        let b0 = backend(|_| ok("b0"));
        let b1 = backend(|_| ok("b1"));
        let cfg = format!(
            "sites:\n  a.test:\n    to:\n      - addr: \"{}\"\n        name: s0\n      - addr: \"{}\"\n        name: s1\n    balance: first\n    health: off\n    use_server: [\"s1 if admin\"]\n{ADMIN_ACL}",
            b0.addr, b1.addr
        );
        let p = proxy(&cfg, opts());
        let (plain, admin) = client(move || {
            (one(p, &get("")).unwrap(), one(p, &get("X-Admin: 1\r\n")).unwrap())
        })
        .await;
        assert_eq!(plain.body, b"b0", "no condition: the balancer picks the first server");
        assert_eq!(admin.body, b"b1", "use_server sends the matching request to s1");
    });
}

#[test]
fn use_server_skips_a_down_server_and_the_balancer_picks() {
    rt::block_on(async {
        let live = backend(|_| ok("live"));
        let cfg = format!(
            "sites:\n  a.test:\n    to:\n      - addr: \"{}\"\n        name: s0\n      - addr: \"127.0.0.1:1\"\n        name: s1\n    balance: first\n    health: {{ every: 20ms, timeout: 100ms, rise: 1, fall: 1 }}\n    use_server: [\"s1\"]\n",
            live.addr
        );
        let p = proxy_with_health(&cfg);
        let r = client(move || {
            std::thread::sleep(std::time::Duration::from_millis(400));
            one(p, &get("")).unwrap()
        })
        .await;
        assert_eq!(r.status, 200, "a down server is not used by use_server");
        assert_eq!(r.body, b"live");
    });
}

#[test]
fn force_persist_takes_the_down_cookie_server_only_when_the_condition_holds() {
    rt::block_on(async {
        let live = backend(|_| ok("live"));
        let cfg = format!(
            "sites:\n  a.test:\n    to:\n      - addr: \"127.0.0.1:1\"\n        cookie: dead\n        name: s1\n      - addr: \"{}\"\n        cookie: alive\n        name: s0\n    balance: first\n    health: {{ every: 20ms, timeout: 100ms, rise: 1, fall: 1 }}\n    cookie: {{ name: SRV }}\n    force_persist: [\"if admin\"]\n{ADMIN_ACL}",
            live.addr
        );
        let p = proxy_with_health(&cfg);
        let cookie = b"GET / HTTP/1.1\r\nHost: a.test\r\nCookie: SRV=dead\r\n";
        let (plain, forced) = client(move || {
            std::thread::sleep(std::time::Duration::from_millis(400));
            let mut admin = cookie.to_vec();
            admin.extend_from_slice(b"X-Admin: 1\r\n\r\n");
            let mut plain = cookie.to_vec();
            plain.extend_from_slice(b"\r\n");
            (one(p, &plain).unwrap(), one(p, &admin).unwrap())
        })
        .await;
        assert_eq!(plain.status, 200, "without the condition the down cookie server is ignored");
        assert_eq!(plain.body, b"live");
        assert_eq!(forced.status, 503, "force_persist sends the request to the down server");
    });
}

#[test]
fn force_persist_keeps_every_retry_on_the_cookie_server_even_with_redispatch() {
    rt::block_on(async {
        let live = backend(|_| ok("live"));
        let cfg = format!(
            "sites:\n  a.test:\n    to:\n      - addr: \"127.0.0.1:1\"\n        cookie: dead\n        name: s1\n      - addr: \"{}\"\n        cookie: alive\n        name: s0\n    balance: round-robin\n    health: off\n    redispatch: true\n    retries: 3\n    cookie: {{ name: SRV }}\n    force_persist: [\"if admin\"]\n{ADMIN_ACL}",
            live.addr
        );
        let p = proxy(&cfg, opts());
        let cookie = b"GET / HTTP/1.1\r\nHost: a.test\r\nCookie: SRV=dead\r\n";
        let (plain, forced) = client(move || {
            let mut admin = cookie.to_vec();
            admin.extend_from_slice(b"X-Admin: 1\r\n\r\n");
            let mut plain = cookie.to_vec();
            plain.extend_from_slice(b"\r\n");
            (one(p, &plain).unwrap(), one(p, &admin).unwrap())
        })
        .await;
        assert_eq!(plain.status, 200, "without force_persist the last retry redispatches");
        assert_eq!(plain.body, b"live");
        assert_eq!(forced.status, 503, "force_persist disables redispatch: every retry stays on the dead cookie server");
        assert_eq!(live.seen.borrow().len(), 1, "only the plain request reached the live server");
    });
}

#[test]
fn ignore_persist_drops_the_cookie_for_matching_requests() {
    rt::block_on(async {
        let a = backend(|_| ok("A"));
        let b = backend(|_| ok("B"));
        let cfg = format!(
            "sites:\n  a.test:\n    to:\n      - addr: \"{}\"\n        cookie: a\n      - addr: \"{}\"\n        cookie: b\n    balance: first\n    health: off\n    cookie: {{ name: SRV }}\n    ignore_persist: [\"if admin\"]\n{ADMIN_ACL}",
            a.addr, b.addr
        );
        let p = proxy(&cfg, opts());
        let (kept, ignored) = client(move || {
            (
                one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\nCookie: SRV=b\r\n\r\n").unwrap(),
                one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\nCookie: SRV=b\r\nX-Admin: 1\r\n\r\n").unwrap(),
            )
        })
        .await;
        assert_eq!(kept.body, b"B", "the cookie names server b");
        assert_eq!(ignored.body, b"A", "ignore_persist: the balancer picks again");
        assert!(ignored.header("set-cookie").is_none(), "no cookie is inserted for an ignored request");
    });
}

/// `use_server` may take the name from the request. A name that no server has is as no rule, and a
/// server that is down is not taken.
#[test]
fn use_server_takes_the_name_that_a_format_gives() {
    rt::block_on(async {
        let (b0, b1) = (backend(|_| ok("b0")), backend(|_| ok("b1")));
        let cfg = format!(
            "sites:\n  a.test:\n    to:\n      - addr: \"{}\"\n        name: s0\n      - \"127.0.0.1:1\"\n      - addr: \"{}\"\n        name: s1\n    balance: first\n    health: off\n    use_server: [\"%[req.hdr(x-server),lower,regsub(no such,s0)] if {{ req.hdr(x-server) -m found }}\"]\n",
            b0.addr, b1.addr
        );
        let p = proxy(&cfg, opts());
        let got = client(move || ["", "X-Server: S1\r\n", "X-Server: s9\r\n"].map(|h| one(p, &get(h)).unwrap().body)).await;
        assert_eq!(got, [&b"b0"[..], b"b1", b"b0"]);
    });
}
