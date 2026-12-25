//! Cookie persistence on HTTP/1 routes, end to end against local backends that echo their id.

use crate::support;

use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use support::*;
use uniproxy_core::cookie;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

fn opts() -> HttpOptions {
    HttpOptions::default()
}

/// Two servers with cookie values `s0` and `s1`, round-robin, no health checks.
fn two_servers(b0: SocketAddr, b1: SocketAddr, cookie_block: &str) -> String {
    format!(
        "sites:\n  a.test:\n    to:\n      - addr: \"{b0}\"\n        cookie: s0\n      - addr: \"{b1}\"\n        cookie: s1\n    balance: round-robin\n    health: off\n    cookie: {{ name: SRV{cookie_block} }}\n"
    )
}

fn get(cookie: Option<&str>) -> Vec<u8> {
    match cookie {
        Some(c) => format!("GET / HTTP/1.1\r\nHost: a.test\r\nCookie: {c}\r\n\r\n").into_bytes(),
        None => b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
    }
}

#[test]
fn insert_sets_the_cookie_and_a_client_with_it_stays_on_its_server() {
    rt::block_on(async {
        let b0 = backend(|_| ok("b0"));
        let b1 = backend(|_| ok("b1"));
        let p = proxy(&two_servers(b0.addr, b1.addr, ""), opts());
        let (first_set, on_s1, on_s0) = client(move || {
            let first = one(p, &get(None)).unwrap();
            let s1: Vec<_> = (0..4).map(|_| one(p, &get(Some("SRV=s1"))).unwrap()).collect();
            let s0: Vec<_> = (0..4).map(|_| one(p, &get(Some("SRV=s0"))).unwrap()).collect();
            (first.header("set-cookie"), s1, s0)
        })
        .await;
        let first_set = first_set.expect("a Set-Cookie on the first answer");
        assert!(first_set == "SRV=s0; path=/" || first_set == "SRV=s1; path=/", "{first_set}");
        assert!(on_s1.iter().all(|r| r.body == b"b1"), "cookie for s1 goes to s1");
        assert!(on_s1.iter().all(|r| r.header("set-cookie").is_none()), "a client that holds its cookie gets none");
        assert!(on_s0.iter().all(|r| r.body == b"b0"), "cookie for s0 goes to s0");
    });
}

/// `redispatch` is for retries: a request that has not failed goes where its cookie says.
#[test]
fn a_client_stays_on_its_server_with_redispatch_as_well() {
    rt::block_on(async {
        let (b0, b1) = (backend(|_| ok("b0")), backend(|_| ok("b1")));
        for redispatch in ["true", "1", "3"] {
            let p = proxy(&format!("{}    redispatch: {redispatch}\n", two_servers(b0.addr, b1.addr, "")), opts());
            let answers = client(move || [(); 6].map(|()| one(p, &get(Some("SRV=s1"))).unwrap().body)).await;
            assert!(answers.iter().all(|body| body == b"b1"), "{redispatch}: {answers:?}");
        }
    });
}

#[test]
fn a_cookie_for_a_dead_server_is_redispatched_and_the_cookie_moves() {
    rt::block_on(async {
        let live = backend(|_| ok("live"));
        // Port 1 refuses connections: the server is "up" (no health check) but unusable.
        let cfg = format!(
            "sites:\n  a.test:\n    to:\n      - addr: \"127.0.0.1:1\"\n        cookie: dead\n      - addr: \"{}\"\n        cookie: alive\n    balance: round-robin\n    health: off\n    redispatch: true\n    cookie: {{ name: SRV }}\n",
            live.addr
        );
        let p = proxy(&cfg, opts());
        let r = client(move || one(p, &get(Some("SRV=dead"))).unwrap()).await;
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"live");
        assert_eq!(r.header("set-cookie").as_deref(), Some("SRV=alive; path=/"));
    });
}

#[test]
fn indirect_removes_the_cookie_before_the_backend_and_direct_keeps_it() {
    rt::block_on(async {
        let b = backend(|_| ok("b"));
        let with = proxy(&format!("sites:\n  a.test:\n    to: [\"{}\"]\n    health: off\n    cookie: {{ name: SRV, indirect: true }}\n", b.addr), opts());
        let without = proxy(&format!("sites:\n  a.test:\n    to: [\"{}\"]\n    health: off\n    cookie: {{ name: SRV }}\n", b.addr), opts());
        client(move || {
            one(with, &get(Some("other=x; SRV=s0"))).unwrap();
            one(without, &get(Some("other=x; SRV=s0"))).unwrap();
        })
        .await;
        let seen = b.seen.borrow();
        assert_eq!(seen[0].header("cookie").as_deref(), Some("other=x"), "indirect strips the persistence cookie");
        assert_eq!(seen[1].header("cookie").as_deref(), Some("other=x; SRV=s0"), "without indirect it is forwarded");
    });
}

#[test]
fn nocache_adds_cache_control_private_only_with_a_cookie() {
    rt::block_on(async {
        let b0 = backend(|_| ok("b0"));
        let b1 = backend(|_| ok("b1"));
        let nocache = proxy(&two_servers(b0.addr, b1.addr, ", nocache: true"), opts());
        let plain = proxy(&two_servers(b0.addr, b1.addr, ""), opts());
        let (with, without) = client(move || {
            let with = one(nocache, &get(None)).unwrap();
            let without = one(plain, &get(None)).unwrap();
            (with, without)
        })
        .await;
        assert!(with.header("set-cookie").is_some());
        assert_eq!(with.header("cache-control").as_deref(), Some("private"));
        assert!(without.header("set-cookie").is_some());
        assert_eq!(without.header("cache-control"), None);
    });
}

#[test]
fn maxidle_writes_the_last_seen_date_in_haproxy_format() {
    rt::block_on(async {
        let b0 = backend(|_| ok("b0"));
        let b1 = backend(|_| ok("b1"));
        let p = proxy(&two_servers(b0.addr, b1.addr, ", maxidle: 30m"), opts());
        let r = client(move || one(p, &get(None)).unwrap()).await;
        let set = r.header("set-cookie").expect("Set-Cookie");
        let value = set.strip_suffix("; path=/").expect("path attribute last");
        let (name, cookie_value) = value.split_once('=').unwrap();
        assert_eq!(name, "SRV");
        let parsed = cookie::parse_value(cookie_value.as_bytes());
        assert!(parsed.server == b"s0" || parsed.server == b"s1", "{set}");
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as u32;
        let last = parsed.last.expect("a last-seen date");
        assert!(now.abs_diff(last) < 10, "last-seen {last} is not near now {now}");
        assert_eq!(parsed.first, None, "maxlife is not set: no first-seen date");
    });
}

#[test]
fn an_expired_cookie_counts_as_absent() {
    rt::block_on(async {
        let b0 = backend(|_| ok("b0"));
        let b1 = backend(|_| ok("b1"));
        let p = proxy(&two_servers(b0.addr, b1.addr, ", maxidle: 30m"), opts());
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as u32;
        let old = String::from_utf8(cookie::s30_to_b64((now - 7200) >> 2).to_vec()).unwrap();
        let stale = format!("SRV=s1|{old}");
        let r = client(move || one(p, &get(Some(&stale))).unwrap()).await;
        assert!(r.header("set-cookie").is_some(), "an expired cookie is replaced, not trusted");
    });
}

#[test]
fn retries_zero_gives_up_on_a_refused_connect_and_the_default_does_not() {
    rt::block_on(async {
        let live = backend(|_| ok("live"));
        let mk = |retries: &str| {
            format!(
                "sites:\n  a.test:\n    to: [\"127.0.0.1:1\", \"{}\"]\n    balance: first\n    health: off\n    retries: {retries}\n",
                live.addr
            )
        };
        let none = proxy(&mk("0"), opts());
        let dflt = proxy(&format!("sites:\n  a.test:\n    to: [\"127.0.0.1:1\", \"{}\"]\n    balance: first\n    health: off\n", live.addr), opts());
        let (a, b) = client(move || (one(none, &get(None)).unwrap(), one(dflt, &get(None)).unwrap())).await;
        assert_eq!(a.status, 503, "no retry: the refused connect is final");
        assert_eq!(b.status, 200, "default retries reach the live server");
        assert_eq!(b.body, b"live");
    });
}

fn post() -> Vec<u8> {
    b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 0\r\n\r\n".to_vec()
}

#[test]
fn postonly_sets_the_cookie_only_on_answers_to_post() {
    rt::block_on(async {
        let b0 = backend(|_| ok("b0"));
        let b1 = backend(|_| ok("b1"));
        let p = proxy(&two_servers(b0.addr, b1.addr, ", postonly: true"), opts());
        let (get_answer, post_answer) = client(move || (one(p, &get(None)).unwrap(), one(p, &post()).unwrap())).await;
        assert!(get_answer.header("set-cookie").is_none(), "a GET answer gets no cookie");
        assert!(post_answer.header("set-cookie").is_some_and(|c| c.starts_with("SRV=s")), "a POST answer gets it");
    });
}

#[test]
fn several_domains_and_attrs_follow_the_server_in_set_cookie() {
    rt::block_on(async {
        let b0 = backend(|_| ok("b0"));
        let b1 = backend(|_| ok("b1"));
        let block = ", domain: [a.test, .b.test], attrs: [\"SameSite=Lax\"], httponly: true";
        let p = proxy(&two_servers(b0.addr, b1.addr, block), opts());
        let r = client(move || one(p, &get(None)).unwrap()).await;
        let c = r.header("set-cookie").expect("a Set-Cookie");
        assert!(c.ends_with("; path=/; domain=a.test; domain=.b.test; HttpOnly; SameSite=Lax"), "{c}");
    });
}

#[test]
/// `cookie: off` is HAProxy's server without a cookie: its answers remove the client's cookie.
fn a_server_without_a_cookie_value_has_its_cookie_removed() {
    rt::block_on(async {
        let b0 = backend(|_| ok("b0"));
        let b1 = backend(|_| ok("b1"));
        let cfg = format!(
            "sites:\n  a.test:\n    to:\n      - addr: \"{}\"\n        cookie: s0\n        name: s0\n      - addr: \"{}\"\n        name: s1\n        cookie: off\n    balance: first\n    health: off\n    use_server: [\"s1\"]\n    cookie: {{ name: SRV }}\n",
            b0.addr, b1.addr
        );
        let p = proxy(&cfg, opts());
        let r = client(move || one(p, &get(None)).unwrap()).await;
        assert_eq!(r.body, b"b1", "use_server sends the request to the server without a cookie");
        assert_eq!(r.header("set-cookie").as_deref(), Some("SRV=; Expires=Thu, 01-Jan-1970 00:00:01 GMT; path=/"));
    });
}

/// A server with no `cookie:` of its own keeps the id derived from its address, as before `off`
/// existed: the client gets it in `Set-Cookie`, the same between starts.
#[test]
fn a_server_without_a_cookie_key_is_named_by_a_derived_id() {
    rt::block_on(async {
        let b0 = backend(|_| ok("b0"));
        let cfg = format!("sites:\n  a.test:\n    to: [\"{}\"]\n    health: off\n    cookie: {{ name: SRV }}\n", b0.addr);
        let p = proxy(&cfg, opts());
        let r = client(move || one(p, &get(None)).unwrap()).await;
        let want = cookie::id_of(&b0.addr.to_string(), None);
        let set = r.header("set-cookie").expect("a Set-Cookie");
        assert!(set.starts_with(&format!("SRV={want};")), "{set} must name the server by {want}");
    });
}
