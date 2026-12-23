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
