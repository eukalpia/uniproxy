//! Runtime API over HTTP: `clear counters` (all, one server), `set server ... addr` (what it
//! reports and what it moves), `set server ... health` on a server that tracks another one, the
//! frontends (`disable|enable frontend`, `set maxconn frontend|global`, `set rate-limit`), and
//! `show cli sockets`, and `disable|enable health`, `set server ... agent`.

use crate::support;

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};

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
    Rig { front, admin, backend: b.addr, server: format!("a.test/{}", b.addr) }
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
    Tracking { admin, tracked: "ra/s1".to_owned() }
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
    let req = format!("POST /api HTTP/1.1\r\nHost: localhost\r\n{auth}Content-Length: {}\r\n\r\n{cmd}", cmd.len());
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
fn clear_counters_resets_the_maxima_and_keeps_the_totals() {
    let (before, cleared, after) = with_rig(|r| {
        hit(r.front, 2);
        let front = |name: &str| frontend_cell(&api(r.admin, "show stat", None), "http", name);
        let from = Instant::now();
        while front("scur").as_deref() != Some("0") {
            assert!(from.elapsed() < Duration::from_secs(10), "the clients have left");
            std::thread::sleep(Duration::from_millis(5));
        }
        let before = (front("smax"), front("stot"));
        let cleared = api(r.admin, "clear counters", Some(TOKEN));
        (before, cleared, (front("smax"), front("stot")))
    });
    assert_eq!(cleared, "");
    assert_ne!(before.0.as_deref(), Some("0"), "{before:?}");
    assert_eq!(after, (Some("0".into()), before.1), "nothing is open, and the totals stay");
}

#[test]
fn clear_counters_server_resets_one_server_and_names_it_or_refuses() {
    let (stat_before, denied, cleared, stat_after, unknown, unknown_backend) = with_rig(|r| {
        hit(r.front, 2);
        let stat_before = api(r.admin, "show stat", None);
        let denied = api(r.admin, &format!("clear counters server {}", r.server), None);
        let cleared = api(r.admin, &format!("clear counters server {}", r.server), Some(TOKEN));
        let stat_after = api(r.admin, "show stat", None);
        let unknown = api(r.admin, "clear counters server a.test/nobody", Some(TOKEN));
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

/// `chkdown` is no counter of requests, and begins again all the same.
#[test]
fn clear_counters_forgets_how_often_a_server_went_down() {
    let [before, one, again, all] = rt::block_on(async {
        let r = start_tracking();
        client(move || {
            let downs = || {
                let stat = api(r.admin, "show stat rb 4 -1", None);
                let column = stat.lines().next().unwrap().split(',').position(|c| c == "chkdown").unwrap();
                stat.lines().find(|l| l.starts_with("rb,s2,")).unwrap().split(',').nth(column).unwrap().to_owned()
            };
            let goes_down = || {
                assert_eq!(api(r.admin, "set server rb/s2 health up", Some(TOKEN)), "");
                assert_eq!(api(r.admin, "set server rb/s2 health down", Some(TOKEN)), "");
                downs()
            };
            let before = goes_down();
            api(r.admin, "clear counters server rb/s2", Some(TOKEN));
            let one = downs();
            let again = goes_down();
            api(r.admin, "clear counters all", Some(TOKEN));
            [before, one, again, downs()]
        })
        .await
    });
    assert!(before != "0" && again != "0", "{before} {again}");
    assert_eq!([one, all], ["0", "0"]);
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
        let moved = api(r.admin, &format!("set server {} addr 127.0.0.2 port {port}", r.server), Some(TOKEN));
        // No request there: some systems leave a client of such an address without an answer.
        let away = api(r.admin, "show servers state", None);
        let back = api(r.admin, &format!("set server {} addr 127.0.0.1", r.server), Some(TOKEN));
        let reached = hit(r.front, 1);
        let port_only = api(r.admin, &format!("set server {} addr 127.0.0.1 port 1", r.server), Some(TOKEN));
        let closed = hit(r.front, 1);
        let nothing = api(r.admin, &format!("set server {} addr 127.0.0.1 port 1", r.server), Some(TOKEN));
        let restored = api(r.admin, &format!("set server {} addr 127.0.0.1 port {port}", r.server), Some(TOKEN));
        let state = api(r.admin, "show servers state", None);
        (moved, away, back, reached, port_only, closed, nothing, restored, state, port)
    });
    let (moved, away, back, reached, port_only, closed, nothing, restored, state, port) = out;
    assert_eq!(moved, "IP changed from '127.0.0.1' to '127.0.0.2' by 'stats socket command'\n");
    assert!(away.contains(" 127.0.0.2 "), "{away}");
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
        assert!(health_ok.lines().any(|l| l.contains(" ra ")), "{health_ok}");
    });
}

/// An agent that only ever says `up`, and only when the connection opens.
fn agent_that_says_up() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let _ = s.write_all(b"up\n");
        }
    });
    port
}

/// The operational state of server `s1` in `show servers state`: 0 is down, 2 is up.
fn op_state(admin: SocketAddr) -> String {
    let all = api(admin, "show servers state", None);
    let line = all.lines().find(|l| l.split(' ').nth(3) == Some("s1")).unwrap_or_else(|| panic!("{all}"));
    line.split(' ').nth(5).unwrap().to_owned()
}

fn wait_until(what: &str, cond: impl Fn() -> bool) {
    let from = Instant::now();
    while !cond() {
        assert!(from.elapsed() < Duration::from_secs(10), "{what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn disable_health_stops_the_probes_and_enable_health_resumes_them() {
    rt::block_on(async move {
        let sick = Arc::new(AtomicBool::new(false));
        let probes = Arc::new(AtomicUsize::new(0));
        let (s, p) = (sick.clone(), probes.clone());
        let b = backend(move |_| {
            p.fetch_add(1, SeqCst);
            if s.load(SeqCst) { b"HTTP/1.1 500 No\r\ncontent-length: 0\r\n\r\n".to_vec() } else { ok("A") }
        });
        let yaml = format!(
            "api: {{ token: \"{TOKEN}\" }}\nsites:\n  a.test:\n    to: [{{ addr: \"{}\", name: s1 }}]\n    \
             health: {{ path: /up, every: 20ms, rise: 1, fall: 1, init_state: fully-up }}\n",
            b.addr
        );
        let svc = service(&yaml, HttpOptions::default());
        check_servers(&svc);
        let admin = admin_of(&svc, Some(TOKEN));
        client(move || {
            wait_until("no probe", || probes.load(SeqCst) > 0);
            assert_eq!(api(admin, "disable health a.test/s1", Some(TOKEN)), "");
            // A probe that was already on its way may still arrive.
            std::thread::sleep(Duration::from_millis(100));
            sick.store(true, SeqCst);
            let before = probes.load(SeqCst);
            std::thread::sleep(Duration::from_millis(200));
            assert_eq!((probes.load(SeqCst), op_state(admin)), (before, "2".into()));
            assert_eq!(api(admin, "enable health a.test/s1", Some(TOKEN)), "");
            wait_until("still up", || op_state(admin) == "0");
        })
        .await;
    });
}

/// The checks go where the operator says from the next one on, and so do the questions to the agent.
#[test]
fn set_server_sends_the_checks_and_the_agent_elsewhere() {
    rt::block_on(async move {
        let (sick, well) = (backend(|_| b"HTTP/1.1 500 no\r\ncontent-length: 0\r\n\r\n".to_vec()), backend(|_| ok("A")));
        // An agent that wants to hear a word.
        let asked = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (agent, well) = (asked.local_addr().unwrap().port(), well.addr.port());
        std::thread::spawn(move || {
            for mut s in asked.incoming().flatten() {
                let mut word = [0; 5];
                let is_right = s.read_exact(&mut word).is_ok() && &word == b"hello";
                let _ = s.write_all(if is_right { b"down\n" } else { b"up\n" });
            }
        });
        let yaml = format!(
            "api: {{ token: \"{TOKEN}\" }}\nsites:\n  a.test:\n    to: [{{ addr: \"{}\", name: s1 }}]\n    \
             health: {{ path: /up, every: 20ms, rise: 1, fall: 1, agent: {{ port: 1, inter: 20ms }} }}\n  b.test:\n    \
             to: [{{ addr: \"{}\", name: s2 }}]\n    health: off\n",
            sick.addr, sick.addr
        );
        let svc = service(&yaml, HttpOptions::default());
        check_servers(&svc);
        let admin = admin_of(&svc, Some(TOKEN));
        client(move || {
            let set = |words: &str| api(admin, &format!("set server a.test/s1 {words}"), Some(TOKEN));
            let state = |at: usize| {
                let said = api(admin, "show servers state a.test", None);
                said.lines().nth(2).unwrap().split(' ').nth(at).unwrap().to_owned()
            };
            wait_until("the server is down", || state(5) == "0");
            assert_eq!(set(&format!("check-port {well}")), "");
            wait_until("it is up where the checks go now", || state(5) == "2");
            assert_eq!([state(21), state(22)], [well.to_string(), "-".into()]);
            assert_eq!(set("check-addr 127.0.0.1"), "");
            assert_eq!(state(22), "127.0.0.1");

            // Nobody listens where the agent was looked for.
            assert_eq!(state(24), "1");
            assert_eq!(set("agent-send hello") + &set(&format!("agent-addr 127.0.0.1 port {agent}")), "");
            wait_until("its agent has taken it down", || state(5) == "0");
            assert_eq!([state(23), state(24)], ["127.0.0.1".into(), agent.to_string()]);
            assert_eq!(api(admin, "set server b.test/s2 check-port 80", Some(TOKEN)), "health checks are not enabled on this server\n");
            assert_eq!(api(admin, "set server b.test/s2 agent-send x", Some(TOKEN)), "agent checks are not enabled on this server.\n");
        })
        .await;
    });
}

#[test]
fn set_server_agent_forces_the_state_the_agent_gives() {
    rt::block_on(async move {
        let b = backend(|_| ok("A"));
        let yaml = format!(
            "api: {{ token: \"{TOKEN}\" }}\nsites:\n  a.test:\n    to: [{{ addr: \"{}\", name: s1 }}]\n    \
             health: {{ path: /up, every: 20ms, agent: {{ port: {}, inter: 1h }} }}\n  b.test:\n    \
             to: [{{ addr: \"{}\", name: s2 }}]\n    health: off\n",
            b.addr,
            agent_that_says_up(),
            b.addr
        );
        let svc = service(&yaml, HttpOptions::default());
        check_servers(&svc);
        let admin = admin_of(&svc, Some(TOKEN));
        client(move || {
            let status = || {
                let stat = api(admin, "show stat", None);
                let header: Vec<&str> = stat.lines().next().unwrap().trim_start_matches("# ").split(',').collect();
                let col = header.iter().position(|h| *h == "status").unwrap();
                let row = stat.lines().find(|l| l.split(',').nth(1) == Some("s1")).unwrap_or_else(|| panic!("{stat}"));
                row.split(',').nth(col).unwrap().to_owned()
            };
            // The first round of the agent is over before the state is forced.
            std::thread::sleep(Duration::from_millis(200));
            assert_eq!(api(admin, "set server a.test/s1 agent down", Some(TOKEN)), "");
            assert_eq!(status(), "DOWN (agent)");
            assert_eq!(api(admin, "set server a.test/s1 agent up", Some(TOKEN)), "");
            assert!(status().starts_with("UP"), "{}", status());
            let none = api(admin, "set server b.test/s2 agent down", Some(TOKEN));
            assert_eq!(none, "agent checks are not enabled on this server.\n");
        })
        .await;
    });
}

/// The `show stat` row of frontend `pxname` (its `FRONTEND` line) with its cell `name`.
fn frontend_cell(stat: &str, pxname: &str, name: &str) -> Option<String> {
    let mut lines = stat.lines();
    let header: Vec<&str> = lines.next()?.trim_start_matches("# ").split(',').collect();
    let col = header.iter().position(|h| *h == name)?;
    lines
        .map(|l| l.split(',').collect::<Vec<_>>())
        .find(|cells| cells.first() == Some(&pxname) && cells.get(1) == Some(&"FRONTEND"))
        .and_then(|cells| cells.get(col).map(|c| (*c).to_string()))
}

/// Sends a request on a new connection and tells whether any answer comes within `wait`.
fn answered_within(front: SocketAddr, wait: Duration) -> bool {
    let mut s = connect(front);
    s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
    s.set_read_timeout(Some(wait)).unwrap();
    let mut first = [0u8; 1];
    s.read(&mut first).is_ok_and(|n| n > 0)
}

#[test]
fn a_disabled_frontend_takes_no_new_connections_until_enabled() {
    let (refused_while_off, status_off, enabled, served_after, status_on) = with_rig(|r| {
        let off = api(r.admin, "disable frontend http", Some(TOKEN));
        assert_eq!(off, "", "disable frontend is silent on success");
        let refused_while_off = !answered_within(r.front, Duration::from_millis(400));
        let status_off = frontend_cell(&api(r.admin, "show stat", None), "http", "status");
        // By the number that the statistics give it.
        let number = frontend_cell(&api(r.admin, "show stat", None), "http", "iid").unwrap();
        assert_eq!(api(r.admin, "enable frontend #99", Some(TOKEN)), "No such frontend.\n");
        let enabled = api(r.admin, &format!("enable frontend #{number}"), Some(TOKEN));
        let served_after = answered_within(r.front, Duration::from_secs(5));
        let status_on = frontend_cell(&api(r.admin, "show stat", None), "http", "status");
        (refused_while_off, status_off, enabled, served_after, status_on)
    });
    assert!(refused_while_off, "a disabled frontend answers nothing");
    assert_eq!(status_off.as_deref(), Some("STOP"));
    assert_eq!(enabled, "");
    assert!(served_after, "an enabled frontend answers again");
    assert_eq!(status_on.as_deref(), Some("OPEN"));
}

#[test]
fn frontend_controls_need_admin() {
    let (disable, maxconn, global) = with_rig(|r| {
        (
            api(r.admin, "disable frontend http", None),
            api(r.admin, "set maxconn frontend http 5", None),
            api(r.admin, "set maxconn global 5", None),
        )
    });
    assert!(disable.contains("Permission denied"), "{disable}");
    assert!(maxconn.contains("Permission denied"), "{maxconn}");
    assert!(global.contains("Permission denied"), "{global}");
}

#[test]
fn set_maxconn_frontend_shows_in_stats_and_global_is_bounded_by_the_configuration() {
    let (frontend, out_of_range, restored, info_before, info_after, unknown) = with_rig(|r| {
        let frontend = api(r.admin, "set maxconn frontend http 7", Some(TOKEN));
        let shown = frontend_cell(&api(r.admin, "show stat", None), "http", "slim");
        let out_of_range = api(r.admin, "set maxconn global 100001", Some(TOKEN));
        let info_before = api(r.admin, "show info", None);
        assert_eq!(api(r.admin, "set maxconn global 50", Some(TOKEN)), "");
        let info_after = api(r.admin, "show info", None);
        let restored = api(r.admin, "set maxconn global 0", Some(TOKEN));
        let unknown = api(r.admin, "disable frontend nope", Some(TOKEN));
        (format!("{frontend}|{}", shown.unwrap_or_default()), out_of_range, restored, info_before, info_after, unknown)
    });
    assert_eq!(frontend, "|7", "the new limit is in show stat");
    assert_eq!(out_of_range, "Value out of range.\n", "above the configured limit is refused");
    assert_eq!(restored, "");
    assert_eq!(info_field(&info_before, "Maxconn"), Some("100000"), "{info_before}");
    assert_eq!(info_field(&info_after, "Maxconn"), Some("50"), "{info_after}");
    assert_eq!(unknown, "No such frontend.\n");
}

#[test]
fn a_rate_limit_delays_clients_and_drops_none() {
    for what in ["connections", "sessions", "ssl-sessions"] {
        let (said, took, lifted) = with_rig(move |r| {
            let said = api(r.admin, &format!("set rate-limit {what} global 1"), Some(TOKEN));
            let three = || {
                let began = Instant::now();
                assert!((0..3).all(|_| answered_within(r.front, Duration::from_secs(5))), "{what}");
                began.elapsed()
            };
            let took = three();
            api(r.admin, &format!("set rate-limit {what} global 0"), Some(TOKEN));
            (said, took, three())
        });
        assert_eq!(said, "");
        let of_all = what != "ssl-sessions";
        assert_eq!(took > Duration::from_millis(900), of_all, "{what}: {took:?}");
        assert!(lifted < Duration::from_millis(900), "{what}: {lifted:?}");
    }
}

#[test]
fn show_cli_sockets_lists_the_endpoint_with_its_level() {
    let (with_token, without) = with_rig(|r| (api(r.admin, "show cli sockets", Some(TOKEN)), api(r.admin, "show cli sockets", None)));
    assert!(with_token.starts_with("# socket lvl processes\n"), "{with_token}");
    assert!(with_token.trim_end().ends_with(" admin all"), "{with_token}");
    assert_eq!(with_token, without, "the socket's level does not depend on who asks");
}

#[test]
fn show_servers_conn_keeps_haproxy_columns_and_checks_the_backend() {
    let (out, unknown) = with_rig(|r| {
        hit(r.front, 1);
        (api(r.admin, "show servers conn", None), api(r.admin, "show servers conn nope", None))
    });
    let mut lines = out.lines();
    assert_eq!(
        lines.next(),
        Some("# bkname/svname bkid/svid addr port - purge_delay served used_cur used_max need_est idle_sess unsafe_nb safe_nb idle_lim idle_cur idle_per_thr[1]"),
        "{out}"
    );
    let row = lines.next().unwrap_or_else(|| panic!("no server row: {out}"));
    let cells: Vec<&str> = row.split(' ').collect();
    assert_eq!(cells.len(), 16, "{row}");
    assert!(cells[0].starts_with("a.test/"), "{row}");
    assert_eq!(cells[4], "-", "{row}");
    assert_eq!(cells[6], "0", "the request is over: nothing is in use: {row}");
    assert_eq!(unknown, "No such backend.\n");
}

#[test]
fn show_libs_lists_the_build_and_needs_operator() {
    let (user, operator) = with_rig(|r| (api(r.admin, "show libs", None), api(r.admin, "show libs", Some(TOKEN))));
    assert!(user.contains("Permission denied"), "{user}");
    assert!(operator.starts_with("# name version\n"), "{operator}");
    assert!(operator.lines().any(|l| l.starts_with("uniproxy-admin ")), "{operator}");
}

#[test]
fn set_rate_limit_and_disable_frontend_are_refused_for_users() {
    let (rate, frontend) = with_rig(|r| {
        (api(r.admin, "set rate-limit connections global 9", None), api(r.admin, "enable frontend https", None))
    });
    assert!(rate.contains("Permission denied"), "{rate}");
    assert!(frontend.contains("Permission denied"), "{frontend}");
}

/// Servers that get no new requests are none that a backend can count on: every kind of the statistics
/// says so, or nobody is warned while clients get 503.
#[test]
fn a_backend_whose_servers_are_all_taken_out_is_down_in_every_statistic() {
    rt::block_on(async move {
        let (a, b) = (backend(|_| ok("A")), backend(|_| ok("B")));
        let yaml = format!(
            "api: {{ token: \"{TOKEN}\" }}\nsites:\n  a.test:\n    health: off\n    to:\n      \
             - {{ addr: \"{}\", name: s1, weight: 100 }}\n      - {{ addr: \"{}\", name: s2, weight: 50 }}\n",
            a.addr, b.addr
        );
        let svc = service(&yaml, HttpOptions::default());
        let admin = admin_of(&svc, Some(TOKEN));
        client(move || {
            let page = |path: &str| String::from_utf8(one(admin, format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes()).unwrap().body).unwrap();
            // Of the backend: whether it is up, its active servers and its weight, by `show stat`, the
            // metrics, and (without the last two) the JSON and the CSV of the statistics.
            let state = || {
                let stat = api(admin, "show stat", None);
                let header: Vec<&str> = stat.lines().next().unwrap().trim_start_matches("# ").split(',').collect();
                let row: Vec<&str> = stat.lines().find(|l| l.starts_with("a.test,BACKEND,")).unwrap().split(',').collect();
                let of = |name: &str| row[header.iter().position(|h| *h == name).unwrap()].to_owned();
                let by_stat = (of("status") == "UP", of("act"), of("weight"));

                let metrics = page("/metrics");
                let value = |start: &str| metrics.lines().find(|l| l.starts_with(start)).unwrap_or_else(|| panic!("{start} in {metrics}")).rsplit(' ').next().unwrap().to_owned();
                let by_metrics = (
                    value("haproxy_backend_status{proxy=\"a.test\",state=\"UP\"}") == "1",
                    value("haproxy_backend_active_servers{proxy=\"a.test\"}"),
                    value("haproxy_backend_weight{proxy=\"a.test\"}"),
                );
                assert_eq!(by_stat, by_metrics);

                let json: String = page("/stats.json").split_whitespace().collect();
                let backends = json.split("\"backends\":").nth(1).unwrap().split("\"servers\":[").next().unwrap();
                assert_eq!(backends.contains("\"status\":\"UP\""), by_stat.0, "{backends}");
                let csv = page("/stats.csv");
                let row = csv.lines().find(|l| l.starts_with("a.test,BACKEND,")).unwrap_or_else(|| panic!("{csv}"));
                assert_eq!(row.contains(",UP,"), by_stat.0, "{row}");
                by_stat
            };
            let set = |server: &str, what: &str| assert_eq!(api(admin, &format!("set server a.test/{server} {what}"), Some(TOKEN)), "");
            assert_eq!(state(), (true, "2".into(), "150".into()));
            for (out, back) in [("state maint", "state ready"), ("state drain", "state ready"), ("health stopping", "health up"), ("weight 0", "weight 50"), ("health down", "health up")] {
                set("s2", out);
                assert_eq!(state(), (true, "1".into(), "100".into()), "{out}");
                set("s1", out);
                assert_eq!(state(), (false, "0".into(), "0".into()), "{out}");
                set("s2", back);
                assert_eq!(state(), (true, "1".into(), "50".into()), "{back}");
                set("s1", back.replace("50", "100").as_str());
            }
            set("s1", "health stopping");
            assert!(api(admin, "show stat", None).lines().any(|l| l.starts_with("a.test,s1,") && l.contains(",NOLB,")));
            assert!(page("/metrics").contains("haproxy_server_status{proxy=\"a.test\",server=\"s1\",state=\"NOLB\"} 1"));
            assert!(page("/stats.json").contains("\"NOLB\""));
        })
        .await;
    });
}
