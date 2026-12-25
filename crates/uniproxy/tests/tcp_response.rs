//! `tcp-response content` on a TCP listener: the rules see the first bytes of the server before the
//! client does, and within `inspect-delay` they may wait for more.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

use crate::support::{connect, free_port, start, write_config};

/// Says each part to whoever connects, after the given delay (in milliseconds) before it.
fn greeter(parts: Vec<(&'static str, u64)>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let parts = parts.clone();
            std::thread::spawn(move || {
                for (text, wait) in parts {
                    std::thread::sleep(Duration::from_millis(wait));
                    if s.write_all(text.as_bytes()).is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

/// What the listener says to a client that connects, once the connection ends.
fn heard_by_client(port: u16) -> String {
    let mut s = connect(port);
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut said = String::new();
    let _ = s.read_to_string(&mut said);
    said
}

/// A TCP listener to `backend` with the `tcp_response` lines `rules`: its port, and the process.
fn listener(name: &str, backend: u16, rules: &str) -> (u16, crate::support::Proc) {
    let port = free_port();
    let text = format!("tcp:\n  - listen: \"127.0.0.1:{port}\"\n    to: [\"127.0.0.1:{backend}\"]\n    health: off\n    tcp_response: [{rules}]\n");
    (port, start(&write_config(name, &text)))
}

#[test]
fn a_response_the_rules_let_through_reaches_the_client() {
    let backend = greeter(vec![("BYE there", 0)]);
    let (port, _running) = listener("tcp-response-pass", backend, "\"content reject if { res.payload(0,5) -m str HELLO }\"");
    assert_eq!(heard_by_client(port), "BYE there");
}

#[test]
fn a_response_the_rules_reject_never_reaches_the_client() {
    let backend = greeter(vec![("HELLO there", 0)]);
    let (port, _running) = listener("tcp-response-reject", backend, "\"content reject if { res.payload(0,5) -m str HELLO }\"");
    assert_eq!(heard_by_client(port), "");
}

#[test]
fn a_close_in_the_response_rules_ends_the_connection_before_the_client_hears() {
    let backend = greeter(vec![("HELLO there", 0)]);
    let (port, _running) = listener("tcp-response-close", backend, "\"content close if { res.payload(0,5) -m str HELLO }\"");
    assert_eq!(heard_by_client(port), "");
}

#[test]
fn inspect_delay_lets_the_rules_wait_for_the_bytes_that_decide() {
    // The first part is too short to decide; the rest comes within the delay.
    let backend = greeter(vec![("HE", 0), ("LLO there", 300)]);
    let (port, _running) = listener("tcp-response-delay", backend, "\"inspect-delay 2s\", \"content reject if { res.payload(0,5) -m str HELLO }\"");
    assert_eq!(heard_by_client(port), "");
}

#[test]
fn without_inspect_delay_the_rules_decide_on_the_bytes_there_are() {
    let backend = greeter(vec![("HE", 0), ("LLO there", 300)]);
    let (port, _running) = listener("tcp-response-nodelay", backend, "\"content reject if { res.payload(0,5) -m str HELLO }\"");
    assert_eq!(heard_by_client(port), "HELLO there");
}

/// Reads `size` bytes from whoever connects, and only then says something.
fn listener_first(size: usize, says: &'static str) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut heard = vec![0; size];
                if s.read_exact(&mut heard).is_ok() {
                    let _ = s.write_all(says.as_bytes());
                }
            });
        }
    });
    port
}

#[test]
fn a_server_that_speaks_second_hears_the_client_meanwhile() {
    // More than fits into the buffers on the way: it must flow while the rules wait for the answer.
    const SIZE: usize = 20_000_000;
    let backend = listener_first(SIZE, "HELLO there");
    for (name, rules, expected) in [
        ("tcp-response-second", "\"content reject if { res.payload(0,5) -m str OTHER }\"", "HELLO there"),
        ("tcp-response-second-wait", "\"inspect-delay 30s\", \"content accept if { res.len ge 5 }\"", "HELLO there"),
        ("tcp-response-second-reject", "\"inspect-delay 30s\", \"content reject if { res.payload(0,5) -m str HELLO }\"", ""),
    ] {
        let (port, _running) = listener(name, backend, rules);
        let mut s = connect(port);
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        // The client waits for a while, as one that is typed in.
        std::thread::sleep(Duration::from_millis(50));
        s.write_all(&vec![b'x'; SIZE]).unwrap();
        let mut said = String::new();
        let _ = s.read_to_string(&mut said);
        assert_eq!(said, expected, "{name}");
    }
}
