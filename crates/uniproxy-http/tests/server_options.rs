//! Options of one server in an HTTP route: `disabled`, `track` and `maxqueue`, seen from a client.

use crate::support;

use std::net::SocketAddr;
use std::time::Duration;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

/// An address where nothing listens: the system gives port 1 to nobody, not to a test that runs at
/// the same time either.
fn dead() -> SocketAddr {
    ([127, 0, 0, 1], 1).into()
}

#[test]
fn a_disabled_server_gets_no_requests() {
    rt::block_on(async {
        let (off, on) = (backend(|_| ok("off")), backend(|_| ok("on")));
        let yaml = format!(
            "sites:\n  a.test:\n    to:\n      - addr: \"{}\"\n        disabled: true\n      - \"{}\"\n",
            off.addr, on.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        let bodies = client(move || (0..6).map(|_| one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap().body).collect::<Vec<_>>()).await;
        assert!(bodies.iter().all(|b| b == b"on"), "{bodies:?}");
        assert!(off.seen.borrow().is_empty());
        assert_eq!(off.connections.get(), 0);
    });
}

/// `a.test`'s server `s1` at `tracker` tracks `s2` of route `rb`, which checks `/up` at `target`.
fn tracking_site(tracker: SocketAddr, target: SocketAddr, track: bool) -> String {
    let track = if track { "            track: rb/s2\n" } else { "" };
    format!(
        "sites:\n  a.test:\n    routes:\n      - name: ra\n        to:\n          - addr: \"{tracker}\"\n            name: s1\n{track}  b.test:\n    routes:\n      - name: rb\n        health: {{path: /up, every: 50ms, fall: 1, rise: 1}}\n        to:\n          - addr: \"{target}\"\n            name: s2\n"
    )
}

#[test]
fn a_tracking_server_is_down_when_the_server_it_tracks_is_down() {
    rt::block_on(async {
        let tracker = backend(|_| ok("tracker"));
        let healthy = backend(|s| if s.head.starts_with("GET /up") { ok("up") } else { ok("tracked") });
        let (t, h, gone) = (tracker.addr, healthy.addr, dead());

        // The tracked server is at a dead address: its tracker is down, so nothing answers.
        let down = proxy_with_checks(&tracking_site(t, gone, true));
        let up = proxy_with_checks(&tracking_site(t, h, true));
        // Control: without `track` the tracker is checked itself, and answers.
        let plain = proxy_with_checks(&tracking_site(t, gone, false));
        let (a, b, c) = client(move || (until_status(down, "a.test", 503), until_status(up, "a.test", 200), until_status(plain, "a.test", 200))).await;
        assert!(a, "a tracker of a dead server must answer 503");
        assert!(b, "a tracker of a healthy server must answer 200");
        assert!(c, "without track the tracker is checked itself and answers 200");
        // The tracking server's own address is never probed for `/up`: its state is the tracked one's.
        assert!(tracker.seen.borrow().iter().all(|s| !s.head.starts_with("GET /up")));
    });
}

/// A name with several addresses is several servers, and each of them takes the state of the one that it tracks. The one
/// after them has a state of its own.
#[test]
fn every_replica_of_a_server_tracks_the_other_one() {
    use uniproxy_config::model::Address;
    rt::block_on(async {
        let replicas: Vec<_> = (0..3).map(|_| backend(|_| ok("replica"))).collect();
        let addrs: Vec<SocketAddr> = replicas.iter().map(|b| b.addr).collect();
        let healthy = backend(|_| ok("tracked"));
        let start = |target: SocketAddr, also: &str| {
            let yaml = format!(
                "sites:\n  a.test:\n    routes:\n      - name: ra\n        health: {{path: /up, every: 50ms, fall: 1, rise: 1}}\n        to:\n          - {{ addr: \"app.test:80\", replicas: 3, track: rb/s2 }}\n{also}  b.test:\n    routes:\n      - name: rb\n        health: {{path: /up, every: 50ms, fall: 1, rise: 1}}\n        to:\n          - {{ addr: \"{target}\", name: s2 }}\n"
            );
            let cfg = uniproxy_config::from_yaml(&yaml, "test.yaml").unwrap_or_else(|e| panic!("{e:?}"));
            let svc = uniproxy_http::HttpService::build_with(&cfg, HttpOptions::default(), &|b| match &b.addr {
                Address::Ip(addr) => Ok(vec![(*addr).into()]),
                _ => Ok(addrs.iter().map(|a| (*a).into()).collect()),
            });
            let svc = std::sync::Arc::new(svc.unwrap());
            check_servers(&svc);
            front(&svc, None)
        };
        let own = backend(|_| ok("own"));
        let (down, up, beside) = (start(dead(), ""), start(healthy.addr, ""), start(dead(), &format!("          - \"{}\"\n", own.addr)));
        client(move || {
            assert!(until_status(down, "a.test", 503), "all of them are down");
            assert!(until_status(up, "a.test", 200));
            (0..9).for_each(|_| assert_eq!(get_host(up, "a.test"), Some(200)));
            assert!(until_status(beside, "a.test", 200), "the next server is no replica");
        })
        .await;
        for b in &replicas {
            let seen = b.seen.borrow();
            assert!(!seen.is_empty() && seen.iter().all(|s| !s.head.starts_with("GET /up")), "each one is used, and none is checked");
        }
    });
}

/// Three clients of the server `s0`, which takes one request at a time, come at once. Returns how
/// many of them it has served, and how many `s1`, which is idle.
async fn three_clients_of_a_full_server(options: &str) -> (usize, usize) {
    let (full, peak) = counting_backend(Duration::from_millis(300));
    let idle = backend(|_| ok("idle"));
    let yaml = format!(
        "sites:\n  a.test:\n    cookie: {{ name: SRV }}\n    health: off\n    to:\n      - {{ addr: \"{full}\", cookie: s0, max_connections: 1{options} }}\n      - {{ addr: \"{}\", cookie: s1 }}\n",
        idle.addr
    );
    let p = proxy(&yaml, HttpOptions::default());
    let answers = client(move || {
        let ask = || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\nCookie: SRV=s0\r\n\r\n").unwrap();
        std::thread::scope(|s| [0; 3].map(|_| s.spawn(ask)).map(|t| t.join().unwrap()))
    })
    .await;
    assert!(answers.iter().all(|r| r.status == 200));
    assert_eq!(peak.load(std::sync::atomic::Ordering::SeqCst), 1);
    let on_idle = answers.iter().filter(|r| r.body == b"idle").count();
    (3 - on_idle, on_idle)
}

#[test]
fn clients_wait_for_their_own_server_unless_too_many_do() {
    rt::block_on(async {
        assert_eq!(three_clients_of_a_full_server("").await, (3, 0), "nobody loses the session");
        assert_eq!(three_clients_of_a_full_server(", maxqueue: 1").await, (2, 1), "one is served, one waits, one moves");
    });
}

/// An imported `backend x` with `disabled` keeps its servers, all in maintenance: a request routed
/// to it gets 503, as HAProxy answers for a backend with no server started.
#[test]
fn a_route_whose_servers_are_all_in_maintenance_answers_503() {
    rt::block_on(async {
        let off = backend(|_| ok("off"));
        let yaml = format!("sites:\n  a.test:\n    to:\n      - addr: \"{}\"\n        disabled: true\n", off.addr);
        let p = proxy(&yaml, HttpOptions::default());
        let status = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap().status).await;
        assert_eq!(status, 503);
        assert!(off.seen.borrow().is_empty());
    });
}

/// GET and HEAD are not passed on: the client goes to the server's own address, by the path that the
/// rules have made. All else is served as usual, and the connection stays open.
#[test]
fn a_server_with_a_redirect_sends_readers_elsewhere() {
    let b = answering(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
    let rest = format!(
        "    to: [{{ addr: \"{b}\", redirect: \"https://img.example\" }}]\n    http_request:\n      - 'replace-path /old(.*) /new\\1'\n    http_after_response:\n      - 'set-header x-seen %[status]'\n"
    );
    let lines = log_lines("%ST %ts %HM %s", &rest, 4, |p| {
        let (mut c, mut buf) = (connect(p), Vec::new());
        let mut ask = |request: String, head: bool| {
            std::io::Write::write_all(&mut c, request.as_bytes()).unwrap();
            read_resp(&mut c, &mut buf, head).unwrap()
        };
        let get = ask("GET /old/a.png?x=1 HTTP/1.1\r\nHost: a.test\r\n\r\n".into(), false);
        assert_eq!((get.status, get.header("location").as_deref()), (302, Some("https://img.example/new/a.png?x=1")));
        assert_eq!((get.header("cache-control").as_deref(), get.header("x-seen").as_deref()), (Some("no-cache"), Some("302")));
        assert_eq!((get.header("connection"), get.body.len()), (None, 0));
        let head = ask("HEAD //evil.example/ HTTP/1.1\r\nHost: a.test\r\n\r\n".into(), true);
        assert_eq!((head.status, head.header("location").as_deref()), (302, Some("https://img.example//evil.example/")));
        let post = ask("POST /old HTTP/1.1\r\nHost: a.test\r\nContent-Length: 2\r\n\r\nhi".into(), false);
        assert_eq!((post.status, post.body.as_slice()), (200, &b"ok"[..]));
        // The body of such a GET is not read, so the connection ends with the answer.
        let large = ask(format!("GET / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 100000\r\n\r\n{}", "x".repeat(10)), false);
        assert_eq!((large.status, large.header("connection").as_deref()), (302, Some("close")));
    });
    assert_eq!(lines.iter().filter(|l| l.starts_with("302 LC GET")).count(), 2, "{lines:?}");
    assert!(lines.contains(&format!("302 LC HEAD {b}")) && lines.contains(&format!("200 -- POST {b}")), "{lines:?}");
}

/// The rest of its servers are asked as ever.
#[test]
fn only_the_server_with_the_redirect_sends_away() {
    let (b, _) = counting_backend(Duration::ZERO);
    let yaml = format!("sites:\n  a.test:\n    to: [{{ addr: \"{b}\", redirect: \"https://img.example\" }}, \"127.0.0.1:{}\"]\n    health: off\n", counting_backend(Duration::ZERO).0.port());
    rt::block_on(async move {
        let p = proxy(&yaml, HttpOptions::default());
        let got = client(move || (0..4).map(|_| get_host(p, "a.test").unwrap()).collect::<Vec<_>>()).await;
        assert_eq!((got.iter().filter(|s| **s == 302).count(), got.iter().filter(|s| **s == 200).count()), (2, 2), "{got:?}");
    });
}
