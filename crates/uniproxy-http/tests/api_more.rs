//! Runtime API over HTTP (`POST /api` on the admin port) for the stick-table commands and the
//! statistics the live proxy can report: `show table`, `clear table`, `set table`, the connection
//! fields of `show info`, the queue and check columns of `show stat`, `show activity`,
//! `show threads`, `shutdown sessions server`, and the controls that stay unsupported.

use crate::support;

use std::net::SocketAddr;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

pub(crate) const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// Everything a test drives: the proxy port, the admin port, and the backend's server name.
pub(crate) struct Rig {
    pub(crate) front: SocketAddr,
    pub(crate) admin: SocketAddr,
    pub(crate) server: String,
}

/// Starts a backend, a proxy whose site tracks clients in the ip table `per_ip` (the string
/// table `names` is never tracked), and the admin endpoint. Health checks are off, so the
/// backend stays as configured.
fn start() -> Rig {
    start_with("    health: off\n")
}

/// As [`start`], with the site's `health` lines given.
fn start_with(health: &str) -> Rig {
    let b = backend(|_| ok("A"));
    let yaml = format!(
        "api: {{ token: \"{TOKEN}\" }}\n\
         stick_tables:\n\
         \x20 per_ip: {{ type: ip, size: 1k, expire: 1m, store: [\"http_req_rate(10s)\", \"http_req_cnt\", \"gpc0\"] }}\n\
         \x20 names: {{ type: string, len: 32, size: 10, expire: 1m, store: [\"http_req_cnt\"] }}\n\
         sites:\n\
         \x20 a.test:\n\
         \x20   to: [\"{}\"]\n\
         {}\
         \x20   http_request:\n\
         \x20     - \"track-sc0 src table per_ip\"\n",
        b.addr,
        health
    );
    let svc = service(&yaml, HttpOptions::default());
    check_servers(&svc);
    let front = support::front(&svc, None);
    let admin = admin_of(&svc, Some(TOKEN));
    Rig { front, admin, server: format!("a.test/{}", b.addr) }
}

/// Runs `f` on a client thread against a freshly started rig, inside one runtime.
pub(crate) fn with_rig<T: Send + 'static>(f: impl FnOnce(Rig) -> T + Send + 'static) -> T {
    rt::block_on(async move {
        let rig = start();
        client(move || f(rig)).await
    })
}

/// As [`with_rig`], with the site's `health` lines given.
fn with_rig_health<T: Send + 'static>(health: &'static str, f: impl FnOnce(Rig) -> T + Send + 'static) -> T {
    rt::block_on(async move {
        let rig = start_with(health);
        client(move || f(rig)).await
    })
}

/// Runs one command line through `POST /api`, with or without the admin token.
pub(crate) fn api(admin: SocketAddr, cmd: &str, token: Option<&str>) -> String {
    let auth = token.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
    let req = format!("POST /api HTTP/1.1\r\nHost: localhost\r\n{auth}Content-Length: {}\r\n\r\n{cmd}", cmd.len());
    String::from_utf8(one(admin, req.as_bytes()).unwrap().body).unwrap()
}

/// Sends `n` GET requests through the proxy, each on its own connection (client 127.0.0.1).
fn hit(front: SocketAddr, n: usize) {
    for _ in 0..n {
        let r = one(front, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
        assert_eq!(r.status, 200);
    }
}

/// The dump line of the entry whose key is `key`, if the table printed one.
fn key_line<'a>(out: &'a str, key: &str) -> Option<&'a str> {
    out.lines().find(|l| l.contains(&format!(" key={key} ")))
}

/// The value of one `show info` field (`Name: value`).
fn info_field<'a>(info: &'a str, name: &str) -> Option<&'a str> {
    info.lines().find_map(|l| l.strip_prefix(name).and_then(|rest| rest.strip_prefix(": ")))
}

/// `show stat` rows as (header, cells) pairs. Both sides keep the trailing empty cell.
fn stat_rows(stat: &str) -> Vec<(Vec<String>, Vec<String>)> {
    let mut lines = stat.lines();
    let header: Vec<String> = lines.next().unwrap().trim_start_matches("# ").split(',').map(str::to_string).collect();
    lines.filter(|l| !l.is_empty()).map(|l| (header.clone(), l.split(',').map(str::to_string).collect())).collect()
}

fn cell(row: &(Vec<String>, Vec<String>), name: &str) -> String {
    let i = row.0.iter().position(|h| h == name).unwrap_or_else(|| panic!("no column {name}"));
    row.1.get(i).cloned().unwrap_or_default()
}

#[test]
fn show_table_lists_every_table_with_type_size_and_used() {
    let list = with_rig(|r| api(r.admin, "show table", None));
    let lines: Vec<&str> = list.lines().collect();
    assert_eq!(lines.len(), 2, "{list}");
    // Listed by name: `names` before `per_ip`.
    assert!(lines[0].starts_with("# table: names, type: string, size:10, used:0"), "{list}");
    assert!(lines[1].starts_with("# table: per_ip, type: ip, size:"), "{list}");
    assert!(lines[1].ends_with(", used:0"), "{list}");
}

#[test]
fn show_table_dumps_entries_in_haproxy_layout_with_rate_periods() {
    let out = with_rig(|r| {
        hit(r.front, 3);
        api(r.admin, "show table per_ip", Some(TOKEN))
    });
    let header = out.lines().next().unwrap();
    assert!(header.starts_with("# table: per_ip, type: ip, size:") && header.ends_with(", used:1"), "{out}");
    let line = key_line(&out, "127.0.0.1").unwrap_or_else(|| panic!("no entry: {out}"));
    // HAProxy: "<ptr>: key=<k> use=<n> exp=<ms>", then the data in data-type id order
    // (gpc0 = 2, http_req_cnt = 9, http_req_rate = 10), rates printed with their period in ms.
    assert!(line.contains(": key=127.0.0.1 use="), "{line}");
    assert!(line.contains(" exp="), "{line}");
    assert!(line.contains(" http_req_cnt=3"), "{line}");
    assert!(line.contains(" http_req_rate(10000)="), "{line}");
    let pos = |s: &str| line.find(s).unwrap_or_else(|| panic!("{s} missing: {line}"));
    assert!(pos(" gpc0=") < pos(" http_req_cnt=") && pos(" http_req_cnt=") < pos(" http_req_rate("), "{line}");
}

#[test]
fn show_table_filters_by_data_and_by_key() {
    let (ge, gt, key, other_key, both) = with_rig(|r| {
        hit(r.front, 3);
        (
            api(r.admin, "show table per_ip data.http_req_cnt ge 3", Some(TOKEN)),
            api(r.admin, "show table per_ip data.http_req_cnt gt 3", Some(TOKEN)),
            api(r.admin, "show table per_ip key 127.0.0.1", Some(TOKEN)),
            api(r.admin, "show table per_ip key 10.9.9.9", Some(TOKEN)),
            api(r.admin, "show table per_ip data.gpc0 eq 0 key 127.0.0.1", Some(TOKEN)),
        )
    });
    assert!(key_line(&ge, "127.0.0.1").is_some(), "ge 3: {ge}");
    assert!(key_line(&gt, "127.0.0.1").is_none(), "gt 3 must not match: {gt}");
    assert!(key_line(&key, "127.0.0.1").is_some(), "{key}");
    assert!(key_line(&other_key, "127.0.0.1").is_none(), "{other_key}");
    assert!(key_line(&both, "127.0.0.1").is_some(), "{both}");
}

#[test]
fn show_table_contents_need_operator_level_as_in_haproxy() {
    let user = with_rig(|r| {
        hit(r.front, 1);
        api(r.admin, "show table per_ip", None)
    });
    assert!(user.contains("# table: per_ip, type: ip, size:"), "{user}");
    assert!(user.contains("# contents not dumped due to insufficient privileges"), "{user}");
    assert!(key_line(&user, "127.0.0.1").is_none(), "{user}");
}

#[test]
fn clear_table_needs_operator_and_removes_by_key_filter_or_all() {
    let out = with_rig(|r| {
        hit(r.front, 2);
        let denied = api(r.admin, "clear table per_ip key 127.0.0.1", None);
        let before = api(r.admin, "show table per_ip key 127.0.0.1", Some(TOKEN));
        let no_match = api(r.admin, "clear table per_ip data.http_req_cnt gt 100", Some(TOKEN));
        let still = api(r.admin, "show table per_ip key 127.0.0.1", Some(TOKEN));
        let by_key = api(r.admin, "clear table per_ip key 127.0.0.1", Some(TOKEN));
        let gone = api(r.admin, "show table per_ip key 127.0.0.1", Some(TOKEN));
        let missing = api(r.admin, "clear table nope", Some(TOKEN));
        hit(r.front, 2);
        let all = api(r.admin, "clear table per_ip", Some(TOKEN));
        let after_all = api(r.admin, "show table per_ip", Some(TOKEN));
        (denied, before, no_match, still, by_key, gone, missing, all, after_all)
    });
    let (denied, before, no_match, still, by_key, gone, missing, all, after_all) = out;
    assert!(denied.contains("Permission denied"), "{denied}");
    assert!(key_line(&before, "127.0.0.1").is_some(), "{before}");
    assert_eq!(no_match, "", "a filter that matches nothing is silent");
    assert!(key_line(&still, "127.0.0.1").is_some(), "{still}");
    assert_eq!(by_key, "");
    assert!(key_line(&gone, "127.0.0.1").is_none(), "{gone}");
    assert_eq!(missing, "No such table\n");
    assert_eq!(all, "");
    assert!(after_all.contains(", used:0"), "{after_all}");
}

#[test]
fn set_table_creates_entries_and_checks_types_and_values() {
    let out = with_rig(|r| {
        let denied = api(r.admin, "set table per_ip key 10.0.0.9 data.gpc0 7", None);
        let set = api(r.admin, "set table per_ip key 10.0.0.9 data.gpc0 7", Some(TOKEN));
        let shown = api(r.admin, "show table per_ip key 10.0.0.9", Some(TOKEN));
        let unknown = api(r.admin, "set table per_ip key 10.0.0.9 data.nope 1", Some(TOKEN));
        let not_stored = api(r.admin, "set table per_ip key 10.0.0.9 data.conn_cnt 1", Some(TOKEN));
        let bad_value = api(r.admin, "set table per_ip key 10.0.0.9 data.gpc0 abc", Some(TOKEN));
        let bad_key = api(r.admin, "set table per_ip key not-an-ip data.gpc0 1", Some(TOKEN));
        let string_set = api(r.admin, "set table names key web.example data.http_req_cnt 5", Some(TOKEN));
        let string_shown = api(r.admin, "show table names key web.example", Some(TOKEN));
        (denied, set, shown, unknown, not_stored, bad_value, bad_key, string_set, string_shown)
    });
    let (denied, set, shown, unknown, not_stored, bad_value, bad_key, string_set, string_shown) = out;
    assert!(denied.contains("Permission denied"), "{denied}");
    assert_eq!(set, "");
    let line = key_line(&shown, "10.0.0.9").unwrap_or_else(|| panic!("{shown}"));
    assert!(line.contains(" gpc0=7"), "{line}");
    assert_eq!(unknown, "Unknown data type\n");
    assert_eq!(not_stored, "Data type not stored in this table\n");
    assert_eq!(bad_value, "Require a valid integer value to store\n");
    assert_eq!(bad_key, "Invalid key\n");
    assert_eq!(string_set, "");
    let s = key_line(&string_shown, "web.example").unwrap_or_else(|| panic!("{string_shown}"));
    assert!(s.contains(" http_req_cnt=5"), "{s}");
}

#[test]
fn show_table_errors_name_the_table_and_the_data_type() {
    let (no_table, unknown, not_stored) = with_rig(|r| {
        (
            api(r.admin, "show table nope", Some(TOKEN)),
            api(r.admin, "show table per_ip data.nope gt 1", Some(TOKEN)),
            api(r.admin, "show table per_ip data.conn_cnt gt 1", Some(TOKEN)),
        )
    });
    assert_eq!(no_table, "No such table\n");
    assert_eq!(unknown, "Filter entry #1: Unknown data type\n");
    assert_eq!(not_stored, "Filter entry #1: Data type not stored in this table\n");
}

#[test]
fn show_info_reports_connection_counters_and_rate() {
    let info = with_rig(|r| {
        hit(r.front, 3);
        api(r.admin, "show info", None)
    });
    let cum: u64 = info_field(&info, "CumConns").and_then(|v| v.parse().ok()).unwrap_or_else(|| panic!("{info}"));
    assert!(cum >= 3, "CumConns {cum}: {info}");
    assert!(info_field(&info, "CurrConns").is_some(), "{info}");
    assert!(info_field(&info, "ConnRate").and_then(|v| v.parse::<u64>().ok()).is_some(), "{info}");
    assert!(info_field(&info, "CumReq").and_then(|v| v.parse::<u64>().ok()).is_some_and(|n| n >= 3), "{info}");
    // Not known to the runtime, so not printed (never a made-up number).
    assert!(info_field(&info, "PoolAlloc_MB").is_none(), "{info}");
    // There is no limit of the memory, which HAProxy says so.
    assert_eq!(info_field(&info, "Memmax_MB"), Some("0"), "{info}");
    // hatop gives up without them.
    for name in ["Uptime", "Maxconn", "Maxpipes", "PipesUsed", "Tasks", "Run_queue", "node"] {
        assert!(info_field(&info, name).is_some(), "{name}: {info}");
    }
    // One process, and it is process 1, as in HAProxy without a master.
    assert_eq!(info_field(&info, "Nbproc"), Some("1"), "{info}");
    assert_eq!(info_field(&info, "Process_num"), Some("1"), "{info}");
    // The limits the process was started with, and the rates and TLS counts it keeps now.
    let hard: u64 = info_field(&info, "Hard_maxconn").and_then(|v| v.parse().ok()).unwrap_or_else(|| panic!("{info}"));
    let maxsock: u64 = info_field(&info, "Maxsock").and_then(|v| v.parse().ok()).unwrap_or_else(|| panic!("{info}"));
    assert_eq!(maxsock, 2 * hard + 1024, "{info}");
    for name in ["ConnRateLimit", "SessRateLimit", "SslRateLimit", "CurrSslConns", "MaxSslConns"] {
        assert!(info_field(&info, name).is_some(), "{name}: {info}");
    }
    assert_eq!(info_field(&info, "ConnRateLimit"), Some("0"), "no limit set: {info}");
}

#[test]
fn check_status_shows_the_probe_kind_for_up_servers_when_the_site_checks() {
    let (stat, state) = with_rig_health("    health: { path: /health }\n", |r| {
        // Until the first check is over there is nothing to tell of it.
        let by = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let state = api(r.admin, "show servers state", None);
            let unknown = state.lines().any(|l| l.starts_with("2 a.test ") && l.split(' ').nth(10) == Some("0"));
            if !unknown || std::time::Instant::now() > by {
                return (api(r.admin, "show stat", None), state);
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    });
    let rows = stat_rows(&stat);
    let srv = rows.iter().find(|r| cell(r, "type") == "2").unwrap_or_else(|| panic!("{stat}"));
    assert_eq!(cell(srv, "check_status"), "L7OK", "HTTP check, server up: {stat}");
    // `show servers state`: srv_check_status is HAProxy's code (L7OK = 15), srv_check_result
    // is CHK_RES_PASSED (3); columns 10 and 11 counting from 0 (be_id is column 0, the same
    // number as in `show stat`: the proxy's `id`, which is 2 when nothing is written).
    assert_eq!(cell(srv, "iid"), "2", "{stat}");
    let line = state.lines().find(|l| l.starts_with("2 a.test ")).unwrap_or_else(|| panic!("{state}"));
    let f: Vec<&str> = line.split(' ').collect();
    assert_eq!(f[10], "15", "srv_check_status: {line}");
    assert_eq!(f[11], "3", "srv_check_result: {line}");
    assert_eq!(f[13], "6", "srv_check_state: CHK_ST_CONFIGURED|CHK_ST_ENABLED: {line}");
}

#[test]
fn show_stat_backend_row_has_queue_length_and_no_check_without_health() {
    let (stat, state) = with_rig(|r| {
        hit(r.front, 1);
        (api(r.admin, "show stat", None), api(r.admin, "show servers state", None))
    });
    let rows = stat_rows(&stat);
    let be = rows.iter().find(|r| cell(r, "svname") == "BACKEND").unwrap_or_else(|| panic!("{stat}"));
    assert_eq!(cell(be, "qcur"), "0", "{stat}");
    let srv = rows.iter().find(|r| cell(r, "type") == "2").unwrap_or_else(|| panic!("{stat}"));
    assert_eq!(cell(srv, "check_status"), "", "health off: no check status: {stat}");
    // No check configured: srv_check_state (column 13) is 0, not CHK_ST_CONFIGURED|ENABLED.
    let line = state.lines().find(|l| l.starts_with("2 a.test ")).unwrap_or_else(|| panic!("{state}"));
    assert_eq!(line.split(' ').nth(13), Some("0"), "{line}");
}

#[test]
fn show_activity_and_threads_are_minimal_and_keep_their_levels() {
    let (denied, activity, threads) = with_rig(|r| {
        (
            api(r.admin, "show activity", None),
            api(r.admin, "show activity", Some(TOKEN)),
            api(r.admin, "show threads", None),
        )
    });
    assert!(denied.contains("Permission denied"), "show activity is operator level: {denied}");
    assert!(activity.lines().any(|l| l.starts_with("uptime_now: ")), "{activity}");
    assert!(
        activity.lines().any(|l| matches!(l, "overload_level: normal" | "overload_level: pressure" | "overload_level: overload")),
        "{activity}"
    );
    // (The threads of a test are not those of the runtime: see command_sockets.rs of the program.)
    assert!(!threads.contains("Permission denied"), "{threads}");
}

/// The server goes on: the next request gets a new connection to it.
#[test]
fn shutdown_sessions_server_ends_what_is_open() {
    let (said, unknown) = with_rig(|r| {
        hit(r.front, 1);
        let said = api(r.admin, &format!("shutdown sessions server {}", r.server), Some(TOKEN));
        hit(r.front, 2);
        (said, api(r.admin, "shutdown sessions server a.test/nobody", Some(TOKEN)))
    });
    assert_eq!(said.trim(), "");
    assert!(unknown.contains("No such server"), "{unknown}");
}

/// A site with one route of the given proxy `id`, whose one server has the given `id`. The
/// numbers are written in the configuration, so the runtime must show them.
fn start_numbered(route_id: u32, server_id: u32) -> Rig {
    let b = backend(|_| ok("A"));
    let yaml = format!(
        "api: {{ token: \"{TOKEN}\" }}\n\
         sites:\n\
         \x20 a.test:\n\
         \x20   routes:\n\
         \x20     - path: /*\n\
         \x20       id: {route_id}\n\
         \x20       to:\n\
         \x20         - addr: \"{}\"\n\
         \x20           id: {server_id}\n",
        b.addr
    );
    let svc = service(&yaml, HttpOptions::default());
    check_servers(&svc);
    let front = support::front(&svc, None);
    let admin = admin_of(&svc, Some(TOKEN));
    Rig { front, admin, server: format!("a.test/{}", b.addr) }
}

#[test]
fn show_stat_and_servers_state_show_the_written_proxy_and_server_ids() {
    let (stat, state) = with_numbered(9, 5, |r| (api(r.admin, "show stat", None), api(r.admin, "show servers state", None)));
    let rows = stat_rows(&stat);
    let be = rows.iter().find(|r| cell(r, "type") == "1").unwrap_or_else(|| panic!("{stat}"));
    assert_eq!(cell(be, "iid"), "9", "{stat}");
    let srv = rows.iter().find(|r| cell(r, "type") == "2").unwrap_or_else(|| panic!("{stat}"));
    assert_eq!((cell(srv, "iid"), cell(srv, "sid")), ("9".to_string(), "5".to_string()), "{stat}");
    assert!(state.lines().any(|l| l.starts_with("9 a.test 5 ")), "{state}");
}

#[test]
fn a_server_and_a_backend_are_named_by_their_numbers_in_commands() {
    let (by_number, by_name) = with_numbered(9, 5, |r| {
        let by_number = api(r.admin, "disable server #9/#5", Some(TOKEN));
        let by_name = api(r.admin, "enable server #9/#4", Some(TOKEN));
        (by_number, by_name)
    });
    assert_eq!(by_number.trim(), "", "a backend and a server by number");
    assert!(by_name.contains("No such server"), "{by_name}");
}

/// Runs `f` against a site with the given route and server numbers.
fn with_numbered<T: Send + 'static>(route_id: u32, server_id: u32, f: impl FnOnce(Rig) -> T + Send + 'static) -> T {
    rt::block_on(async move {
        let rig = start_numbered(route_id, server_id);
        client(move || f(rig)).await
    })
}

#[test]
fn show_stat_selects_by_the_proxy_id_and_the_server_number() {
    let (only_server, only_backend) = with_numbered(9, 5, |r| {
        (api(r.admin, "show stat 9 4 5", None), api(r.admin, "show stat 9 2 -1", None))
    });
    let rows = stat_rows(&only_server);
    assert_eq!(rows.len(), 1, "{only_server}");
    assert_eq!((cell(&rows[0], "type"), cell(&rows[0], "sid")), ("2".to_string(), "5".to_string()), "{only_server}");
    let rows = stat_rows(&only_backend);
    assert_eq!(rows.len(), 1, "{only_backend}");
    assert_eq!(cell(&rows[0], "type"), "1", "{only_backend}");
}

#[test]
fn every_command_for_a_backend_takes_its_number() {
    with_numbered(9, 5, |r| {
        let run = |command: &str| api(r.admin, command, Some(TOKEN));
        for command in ["unpublish backend #9", "publish backend #9"] {
            assert_eq!(run(command).trim(), "", "{command}");
        }
        assert!(run("enable dynamic-cookie backend #9").contains("This backend has no cookie."));
        for command in ["show servers conn #9", "show sess backend #9", "show sess server #9/#5"] {
            assert!(!run(command).contains("No such"), "{command}: {}", run(command));
        }
        assert!(run("show servers state #9").contains(" a.test 5 "));
        assert!(run("wait 1ms be-unknown #9").starts_with("Failed. "));
        for command in ["unpublish backend #8", "show servers state #8", "show sess backend #8", "wait 1ms srv-removable #8/#5"] {
            assert!(run(command).contains("No such backend."), "{command}: {}", run(command));
        }
        assert!(run("wait 1ms be-unknown #8").starts_with("Done."));
    });
}
