//! Runtime API over HTTP: `clear counters` (all, one server), `set server ... addr` (what it
//! reports and what it moves), and `set server ... health` on a server that tracks another one.

use crate::support;

use std::net::SocketAddr;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// The proxy port, the admin port, the backend's address and the name of its server.
struct Rig {
    front: SocketAddr,
    admin: SocketAddr,
    backend: SocketAddr,
    server: String,
}

fn start() -> Rig {
    let b = backend(|_| ok("A"));
    let yaml = format!(
        "api: {{ token: \"{TOKEN}\" }}\n\
         sites:\n\
         \x20 a.test:\n\
         \x20   to: [\"{}\"]\n\
         \x20   health: off\n",
        b.addr
    );
    let svc = service(&yaml, HttpOptions::default());
    let front = support::front(&svc, None);
    let admin = admin_of(&svc, Some(TOKEN));
    Rig { front, admin, backend: b.addr, server: format!("a.test#0/{}", b.addr) }
}

/// A site whose route `ra` takes the state of server `s2` of route `rb`, which has a check.
struct Tracking {
    admin: SocketAddr,
    tracked: String,
}

fn start_tracking() -> Tracking {
    let b = backend(|_| ok("A"));
    let yaml = format!(
        "api: {{ token: \"{TOKEN}\" }}\n\
         sites:\n\
         \x20 a.test:\n\
         \x20   routes:\n\
         \x20     - name: ra\n\
         \x20       to:\n\
         \x20         - addr: {addr}\n\
         \x20           name: s1\n\
         \x20           track: rb/s2\n\
         \x20 b.test:\n\
         \x20   routes:\n\
         \x20     - name: rb\n\
         \x20       health: {{ path: /up }}\n\
         \x20       to:\n\
         \x20         - addr: {addr}\n\
         \x20           name: s2\n",
        addr = b.addr
    );
    let svc = service(&yaml, HttpOptions::default());
    let admin = admin_of(&svc, Some(TOKEN));
    Tracking { admin, tracked: format!("a.test#0/{}", b.addr) }
}

fn with_rig<T: Send + 'static>(f: impl FnOnce(Rig) -> T + Send + 'static) -> T {
    rt::block_on(async move {
        let rig = start();
        client(move || f(rig)).await
    })
}

/// Runs one command line through `POST /api`, with or without the admin token.
fn api(admin: SocketAddr, cmd: &str, token: Option<&str>) -> String {
    let auth = token.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
    let req = format!("POST /api HTTP/1.1\r\nHost: x\r\n{auth}Content-Length: {}\r\n\r\n{cmd}", cmd.len());
    String::from_utf8(one(admin, req.as_bytes()).unwrap().body).unwrap()
}

/// Sends `n` GET requests through the proxy, each on its own connection.
fn hit(front: SocketAddr, n: usize) -> Vec<u16> {
    (0..n)
        .map(|_| one(front, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").map_or(0, |r| r.status))
        .collect()
}

/// The value of one `show info` field (`Name: value`).
fn info_field<'a>(info: &'a str, name: &str) -> Option<&'a str> {
    info.lines().find_map(|l| l.strip_prefix(name).and_then(|rest| rest.strip_prefix(": ")))
}

/// The `show stat` row of the server (type 2) with its cell `name`.
fn server_cell(stat: &str, name: &str) -> Option<String> {
    let mut lines = stat.lines();
    let header: Vec<&str> = lines.next()?.trim_start_matches("# ").split(',').collect();
    let col = header.iter().position(|h| *h == name)?;
    let kind = header.iter().position(|h| *h == "type")?;
    lines
        .map(|l| l.split(',').collect::<Vec<_>>())
        .find(|cells| cells.get(kind) == Some(&"2"))
        .and_then(|cells| cells.get(col).map(|c| (*c).to_string()))
}

#[test]
fn clear_counters_all_needs_admin_and_resets_the_totals() {
    let (before, denied, user_default, oper_default, cleared, after, after_more) = with_rig(|r| {
        hit(r.front, 3);
        let before = api(r.admin, "show info", None);
        let denied = api(r.admin, "clear counters all", Some("wrong-token-but-not-empty-xxxxxx"));
        let user_default = api(r.admin, "clear counters", None);
        let oper_default = api(r.admin, "clear counters", Some(TOKEN));
        let cleared = api(r.admin, "clear counters all", Some(TOKEN));
        let after = api(r.admin, "show info", None);
        hit(r.front, 2);
        let after_more = api(r.admin, "show info", None);
        (before, denied, user_default, oper_default, cleared, after, after_more)
    });
    assert!(info_field(&before, "CumReq").and_then(|v| v.parse::<u64>().ok()).is_some_and(|n| n >= 3), "{before}");
    assert!(denied.contains("Permission denied"), "{denied}");
    assert!(user_default.contains("Permission denied"), "`clear counters` needs operator: {user_default}");
    assert_eq!(oper_default, "", "`clear counters` is silent: it clears only maxima, and none are kept");
    assert_eq!(cleared, "");
    assert_eq!(info_field(&after, "CumReq"), Some("0"), "{after}");
    assert_eq!(info_field(&after, "CumConns"), Some("0"), "{after}");
    assert_eq!(info_field(&after_more, "CumReq"), Some("2"), "{after_more}");
}

#[test]
fn clear_counters_server_resets_one_server_and_names_it_or_refuses() {
    let (stat_before, denied, cleared, stat_after, unknown, unknown_backend) = with_rig(|r| {
        hit(r.front, 2);
        let stat_before = api(r.admin, "show stat", None);
        let denied = api(r.admin, &format!("clear counters server {}", r.server), None);
        let cleared = api(r.admin, &format!("clear counters server {}", r.server), Some(TOKEN));
        let stat_after = api(r.admin, "show stat", None);
        let unknown = api(r.admin, "clear counters server a.test#0/nobody", Some(TOKEN));
        let unknown_backend = api(r.admin, "clear counters server nope/x", Some(TOKEN));
        (stat_before, denied, cleared, stat_after, unknown, unknown_backend)
    });
    assert!(server_cell(&stat_before, "bin").is_some_and(|v| v != "0"), "{stat_before}");
    assert_eq!(server_cell(&stat_before, "stot").as_deref(), Some("2"), "a request is a session: {stat_before}");
    assert_eq!(server_cell(&stat_before, "scur").as_deref(), Some("0"), "{stat_before}");
    assert!(denied.contains("Permission denied"), "{denied}");
    assert_eq!(cleared, "Server counters cleared.\n");
    assert_eq!(server_cell(&stat_after, "bin").as_deref(), Some("0"), "{stat_after}");
    assert_eq!(unknown, "No such server.\n");
    assert_eq!(unknown_backend, "No such backend.\n");
}

#[test]
fn clear_counters_server_with_force_is_accepted() {
    let out = with_rig(|r| api(r.admin, &format!("clear counters server {} force", r.server), Some(TOKEN)));
    assert_eq!(out, "Server counters cleared.\n");
}

#[test]
fn set_server_addr_reports_haproxy_text_and_moves_the_server() {
    let out = with_rig(|r| {
        let port = r.backend.port();
        // Nobody listens on 127.0.0.2: the server is not reached until it is moved back.
        let moved = api(r.admin, &format!("set server {} addr 127.0.0.2 port {port}", r.server), Some(TOKEN));
        let gone = hit(r.front, 1);
        let back = api(r.admin, &format!("set server {} addr 127.0.0.1", r.server), Some(TOKEN));
        let reached = hit(r.front, 1);
        let port_only = api(r.admin, &format!("set server {} addr 127.0.0.1 port 1", r.server), Some(TOKEN));
        let closed = hit(r.front, 1);
        let nothing = api(r.admin, &format!("set server {} addr 127.0.0.1 port 1", r.server), Some(TOKEN));
        let restored = api(r.admin, &format!("set server {} addr 127.0.0.1 port {port}", r.server), Some(TOKEN));
        let state = api(r.admin, "show servers state", None);
        (moved, gone, back, reached, port_only, closed, nothing, restored, state, port)
    });
    let (moved, gone, back, reached, port_only, closed, nothing, restored, state, port) = out;
    assert_eq!(moved, "IP changed from '127.0.0.1' to '127.0.0.2' by 'stats socket command'\n");
    assert_eq!(gone, vec![503], "a server at an address nobody listens on is not reached");
    assert_eq!(back, "IP changed from '127.0.0.2' to '127.0.0.1' by 'stats socket command'\n");
    assert_eq!(reached, vec![200], "the server is reached at its address again");
    assert_eq!(port_only, format!("port changed from '{port}' to '1' by 'stats socket command'\n"));
    assert_eq!(closed, vec![503]);
    assert_eq!(nothing, "nothing changed\n");
    assert_eq!(restored, format!("port changed from '1' to '{port}' by 'stats socket command'\n"));
    assert!(state.contains("127.0.0.1"), "{state}");
}

#[test]
fn set_server_addr_needs_admin_and_a_valid_address() {
    let (denied, bad, bad_port) = with_rig(|r| {
        (
            api(r.admin, &format!("set server {} addr 127.0.0.2", r.server), None),
            api(r.admin, &format!("set server {} addr not-an-ip", r.server), Some(TOKEN)),
            api(r.admin, &format!("set server {} addr 127.0.0.2 port 0", r.server), Some(TOKEN)),
        )
    });
    assert!(denied.contains("Permission denied"), "{denied}");
    assert!(bad.contains("requires an address"), "{bad}");
    assert!(bad_port.contains("requires an address"), "{bad_port}");
}

#[test]
fn set_server_health_is_refused_on_a_tracking_server_and_state_is_not() {
    rt::block_on(async move {
        let tr = start_tracking();
        let (health, state, health_ok) = client(move || {
            (
                api(tr.admin, &format!("set server {} health down", tr.tracked), Some(TOKEN)),
                api(tr.admin, &format!("set server {} state maint", tr.tracked), Some(TOKEN)),
                api(tr.admin, "show servers state", None),
            )
        })
        .await;
        assert_eq!(health, "cannot change health on a tracking server.\n");
        assert_eq!(state, "", "HAProxy accepts a state change on a tracking server");
        assert!(health_ok.lines().any(|l| l.contains(" a.test#0 ")), "{health_ok}");
    });
}
