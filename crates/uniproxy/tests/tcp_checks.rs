//! A TCP listener whose servers are asked over HTTP which of them is the primary: PostgreSQL
//! behind Patroni.

use crate::support;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use support::{Proc, connect, free_port, start, write_config};

/// A database that greets with its name, and what Patroni says about it.
struct Database {
    port: u16,
    patroni: u16,
    is_primary: Arc<AtomicBool>,
}

fn database(name: &'static str, primary: bool) -> Database {
    let (sql, http) = (TcpListener::bind("127.0.0.1:0").unwrap(), TcpListener::bind("127.0.0.1:0").unwrap());
    let is_primary = Arc::new(AtomicBool::new(primary));
    let db = Database { port: sql.local_addr().unwrap().port(), patroni: http.local_addr().unwrap().port(), is_primary: is_primary.clone() };
    std::thread::spawn(move || {
        let mut sessions = Vec::new();
        for s in sql.incoming() {
            let mut s = s.unwrap();
            let _ = s.write_all(name.as_bytes());
            sessions.push(s); // they stay open
        }
    });
    std::thread::spawn(move || {
        for s in http.incoming() {
            let mut s = s.unwrap();
            let mut head = [0; 1024];
            let n = s.read(&mut head).unwrap_or(0);
            let asked = head[..n].starts_with(b"OPTIONS /primary HTTP/1.1\r\n");
            let status = if asked && is_primary.load(Ordering::SeqCst) { "200 OK" } else { "503 Service Unavailable" };
            let _ = s.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").as_bytes());
        }
    });
    db
}

/// Who answers a new client, once it is `name`; and the open session.
fn until_served_by(port: u16, name: &str) -> std::net::TcpStream {
    let started = Instant::now();
    loop {
        let mut s = connect(port);
        let mut got = [0; 1];
        if matches!(s.read(&mut got), Ok(1)) && got == name.as_bytes() {
            return s;
        }
        assert!(started.elapsed() < Duration::from_secs(10), "{name} does not serve");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Clients that come with the first moment of the listener get no server that has not been checked.
#[test]
fn a_server_that_begins_as_down_gets_nobody_before_its_first_check() {
    let config = |port: u16, d: &Database| {
        let health = format!("{{ port: {}, path: /primary, method: OPTIONS, every: 10s, init_state: fully-down }}", d.patroni);
        format!("tcp:\n  - listen: \"127.0.0.1:{port}\"\n    health: {health}\n    to: [\"127.0.0.1:{}\"]\n", d.port)
    };
    for i in 0..5 {
        let (a, port) = (database("a", false), free_port());
        let _p: Proc = start(&write_config(&format!("unchecked-{i}"), &config(port, &a)));
        for _ in 0..20 {
            assert!(!matches!(connect(port).read(&mut [0; 1]), Ok(1..)), "the server was not checked yet");
        }
    }
}

#[test]
fn clients_go_with_the_primary() {
    let (a, b) = (database("a", true), database("b", false));
    let port = free_port();
    let server = |d: &Database| format!("{{ addr: \"127.0.0.1:{}\", check: {{ port: {} }}, on_marked_down: shutdown-sessions }}", d.port, d.patroni);
    let config = format!(
        "tcp:\n  - listen: \"127.0.0.1:{port}\"\n    health: {{ path: /primary, method: OPTIONS, expect: [{{ status: \"200\" }}], every: 30ms, rise: 1, fall: 1, init_state: fully-down }}\n    to:\n      - {}\n      - {}\n",
        server(&a),
        server(&b)
    );
    let _p: Proc = start(&write_config("patroni", &config));
    let mut old = until_served_by(port, "a");

    a.is_primary.store(false, Ordering::SeqCst);
    b.is_primary.store(true, Ordering::SeqCst);
    // The session with the old primary ends without a word from its client.
    old.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let ended = old.read(&mut [0; 1]);
    assert!(!matches!(&ended, Ok(n) if *n > 0) && !matches!(&ended, Err(e) if e.kind() == std::io::ErrorKind::WouldBlock), "{ended:?}");
    until_served_by(port, "b");
    for _ in 0..10 {
        let mut got = [0; 1];
        connect(port).read_exact(&mut got).unwrap();
        assert_eq!(&got, b"b");
    }
}
