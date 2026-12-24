//! A stick table that a TCP listener and a site share: a connection and a request from the same
//! client count in one entry, as the program's `show table` shows it.

use crate::support;

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener};
use std::process::Command;

use support::{BIN, Proc, api, connect, free_port, start, write_config};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// A backend that answers every request with `ok`.
fn backend() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut got = [0u8; 4096];
            let _ = s.read(&mut got);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });
    port
}

fn echo() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut got = Vec::new();
            let _ = s.read_to_end(&mut got);
            let _ = s.write_all(&got);
        }
    });
    port
}

#[test]
fn a_tcp_listener_and_a_site_share_one_table() {
    let (admin, http, listen, site, echo_port) = (free_port(), free_port(), free_port(), backend(), echo());
    let text = format!(
        "listen: {{admin: \"127.0.0.1:{admin}\", http: \"127.0.0.1:{http}\"}}\n\
         api: {{token: {TOKEN}}}\n\
         stick_tables:\n\
         \x20 per_ip: {{type: ip, size: 1k, expire: 1m, store: [\"conn_cnt\", \"conn_cur\", \"http_req_cnt\", \"bytes_in_cnt\", \"bytes_out_cnt\"]}}\n\
         sites:\n\
         \x20 a.test:\n\
         \x20   to: [\"127.0.0.1:{site}\"]\n\
         \x20   health: off\n\
         \x20   http_request:\n\
         \x20     - \"track-sc0 src table per_ip\"\n\
         tcp:\n\
         \x20 - listen: \"127.0.0.1:{listen}\"\n\
         \x20   to: [\"127.0.0.1:{echo_port}\"]\n\
         \x20   health: off\n\
         \x20   tcp_request:\n\
         \x20     - \"connection track-sc0 src table per_ip\"\n"
    );
    let _running: Proc = start(&write_config("tcp-stick", &text));
    // One connection to the TCP listener: it is said, and the echo comes back.
    let mut c = connect(listen);
    c.write_all(b"hi").unwrap();
    c.shutdown(Shutdown::Write).unwrap();
    let mut got = Vec::new();
    c.read_to_end(&mut got).unwrap();
    assert_eq!(got, b"hi");
    // One request to the site, on the same table.
    let mut r = connect(http);
    r.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").unwrap();
    let mut answer = String::new();
    r.read_to_string(&mut answer).unwrap();
    assert!(answer.starts_with("HTTP/1.1 200 OK"), "{answer}");
    let table = api(admin, TOKEN, "show table per_ip");
    let line = table.lines().find(|l| l.contains(" key=127.0.0.1 ")).unwrap_or_else(|| panic!("no entry: {table}"));
    assert!(line.contains(" conn_cnt=2"), "the connection and the request: {line}");
    assert!(line.contains(" http_req_cnt=1"), "only the request is HTTP: {line}");
    assert!(line.contains(" bytes_in_cnt=") && line.contains(" bytes_out_cnt="), "{line}");
}

#[test]
fn the_check_of_a_configuration_knows_the_tables() {
    let checked = |table: &str, log: &str| {
        let text = format!(
            "stick_tables:\n  per_ip: {{type: ip, size: 1k, expire: 1m, store: [conn_cnt]}}\nlog: {{access: stdout, tcp_format: \"%[src_conn_cnt({log})]\"}}\n\
             tcp:\n  - listen: \"127.0.0.1:1\"\n    to: [\"127.0.0.1:2\"]\n    tcp_request:\n      - \"connection track-sc0 src table {table}\"\n"
        );
        let out = Command::new(BIN).arg("-c").arg(write_config("tcp-stick-check", &text)).arg("--check").output().unwrap();
        (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    let (ok, said) = checked("per_ip", "per_ip");
    assert!(ok, "{said}");
    let (ok, said) = checked("per_op", "per_ip");
    assert!(!ok && said.contains("per_op"), "{said}");
    let (ok, said) = checked("per_ip", "per_op");
    assert!(!ok && said.contains("per_op"), "{said}");
}

/// One listener notes who comes, the other turns them away. Only an ACL of it has the name of the
/// table: its rules say nothing of one.
#[test]
fn a_named_acl_of_a_listener_reads_what_another_one_tracks() {
    let (noting, asking, echo_port) = (free_port(), free_port(), echo());
    let listener = |port: u16, rules: &str| {
        format!("  - listen: \"127.0.0.1:{port}\"\n    to: [\"127.0.0.1:{echo_port}\"]\n    health: off\n{rules}")
    };
    let text = format!(
        "stick_tables:\n  per_ip: {{type: ip, size: 1k, expire: 1m, store: [conn_cnt]}}\ntcp:\n{}{}",
        listener(noting, "    tcp_request:\n      - \"connection track-sc0 src table per_ip\"\n"),
        listener(asking, "    acls:\n      known: \"src_conn_cnt(per_ip) gt 0\"\n    tcp_request:\n      - \"connection reject if known\"\n"),
    );
    let _running: Proc = start(&write_config("tcp-stick-acl", &text));
    let talk = |port| {
        let mut c = connect(port);
        let _ = c.write_all(b"hello");
        let _ = c.shutdown(Shutdown::Write);
        let mut got = Vec::new();
        let _ = c.read_to_end(&mut got);
        got
    };
    assert_eq!(talk(asking), b"hello", "nobody is known yet");
    assert_eq!(talk(noting), b"hello");
    assert_eq!(talk(asking), b"", "the address is known now");
}
