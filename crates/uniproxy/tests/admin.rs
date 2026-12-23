//! The admin endpoint of a process that serves TCP and no sites.

#[path = "support/mod.rs"]
mod support;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::{Duration, Instant};

use support::{api, connect, free_port, get, start, write_config};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// Answers every connection with what it said, backwards.
fn mirror() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut said = Vec::new();
            s.read_to_end(&mut said).unwrap();
            said.reverse();
            s.write_all(&said).unwrap();
        }
    });
    port
}

fn through(port: u16, text: &str) -> String {
    let mut s = connect(port);
    let _ = s.write_all(text.as_bytes());
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut said = String::new();
    let _ = s.read_to_string(&mut said);
    said
}

/// The cell `column` of the row of `show stat` that is `name` of the proxy `proxy`.
fn cell(stat: &str, proxy: &str, name: &str, column: &str) -> String {
    let mut rows = stat.lines().map(|l| l.trim_start_matches("# ").split(',').collect::<Vec<_>>());
    let head = rows.next().unwrap();
    let at = |c: &str| head.iter().position(|h| *h == c).unwrap_or_else(|| panic!("no column {c}"));
    let row = rows.find(|r| r.len() > 1 && r[at("pxname")] == proxy && r[at("svname")] == name);
    row.unwrap_or_else(|| panic!("no {proxy}/{name} in {stat}"))[at(column)].to_owned()
}

#[test]
fn tcp_listeners_are_in_the_statistics_and_the_runtime_api_without_any_site() {
    let (port, admin, server) = (free_port(), free_port(), mirror());
    let text = format!(
        "listen: {{admin: \"127.0.0.1:{admin}\"}}\napi: {{token: {TOKEN}}}\n\
         tcp:\n  - {{listen: \"127.0.0.1:{port}\", to: \"127.0.0.1:{server}\", health: off, max_connections: 50}}\n"
    );
    let _running = start(&write_config("admin-tcp", &text));
    assert_eq!(through(port, "abc"), "cba");
    assert_eq!(through(port, "12345"), "54321");

    // The counts of a connection are complete once both of its ends are closed.
    let (proxy, one) = (format!("tcp:127.0.0.1:{port}"), format!("127.0.0.1:{server}#0"));
    let started = Instant::now();
    let stat = loop {
        let stat = api(admin, TOKEN, "show stat");
        if cell(&stat, &proxy, "FRONTEND", "scur") == "0" {
            break stat;
        }
        assert!(started.elapsed() < Duration::from_secs(5), "{stat}");
        std::thread::sleep(Duration::from_millis(10));
    };
    for (name, column, wanted) in [
        ("FRONTEND", "stot", "2"),
        ("FRONTEND", "slim", "50"),
        ("FRONTEND", "mode", "tcp"),
        ("BACKEND", "bin", "8"),
        ("BACKEND", "status", "UP"),
        (&one, "stot", "2"),
        (&one, "bin", "8"),
        (&one, "bout", "8"),
        (&one, "scur", "0"),
    ] {
        assert_eq!(cell(&stat, &proxy, name, column), wanted, "{name} {column}: {stat}");
    }
    let line = format!("haproxy_server_bytes_in_total{{proxy=\"{proxy}\",server=\"{one}\"}} 8\n");
    assert!(get(admin, "/metrics").contains(&line), "{}", get(admin, "/metrics"));
    assert!(api(admin, TOKEN, "show info").contains("CumConns: 2\n"));

    // Without the token nothing changes; in maintenance the server gets no connections.
    let disable = format!("disable server {proxy}/{one}");
    assert!(api(admin, "wrong", &disable).contains("Permission denied"));
    assert_eq!(through(port, "abc"), "cba");
    assert_eq!(api(admin, TOKEN, &disable).trim(), "");
    let state = api(admin, TOKEN, "show servers state");
    let of_server = state.lines().find(|l| l.contains(&one)).expect(&state);
    assert_eq!(of_server.split(' ').nth(6), Some("1"), "{state}");
}
