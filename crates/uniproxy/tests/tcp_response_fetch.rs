//! The fetches of the server's bytes in `tcp-response content`: `res.len`, `res.payload_lv` and
//! `res.ssl_hello_type` wait for the bytes they need within `inspect-delay`.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

use crate::support::{connect, free_port, start, write_config};

/// Says each part to whoever connects, after the given delay (in milliseconds) before it.
fn greeter(parts: Vec<(Vec<u8>, u64)>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let parts = parts.clone();
            std::thread::spawn(move || {
                for (bytes, wait) in parts {
                    std::thread::sleep(Duration::from_millis(wait));
                    if s.write_all(&bytes).is_err() {
                        return;
                    }
                }
                let _ = s.shutdown(std::net::Shutdown::Write);
            });
        }
    });
    port
}

/// What the listener sent to a client that connects.
fn heard_by_client(port: u16) -> Vec<u8> {
    let mut s = connect(port);
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut said = Vec::new();
    let _ = s.read_to_end(&mut said);
    said
}

/// A TCP listener to `backend` with the `tcp_response` lines `rules`: its port, and the process.
fn listener(name: &str, backend: u16, rules: &str) -> (u16, crate::support::Proc) {
    let port = free_port();
    let text = format!("tcp:\n  - listen: \"127.0.0.1:{port}\"\n    to: [\"127.0.0.1:{backend}\"]\n    health: off\n    tcp_response: [{rules}]\n");
    (port, start(&write_config(name, &text)))
}

fn parts(list: &[(&[u8], u64)]) -> Vec<(Vec<u8>, u64)> {
    list.iter().map(|(b, w)| (b.to_vec(), *w)).collect()
}

#[test]
fn res_len_waits_for_the_bytes_that_grow_the_answer() {
    let backend = greeter(parts(&[(b"hel", 0), (b"lo there", 300)]));
    let (port, _running) = listener("tcp-response-len-reject", backend, "\"inspect-delay 2s\", \"content reject if { res.len gt 8 }\"");
    assert_eq!(heard_by_client(port), b"");
}

#[test]
fn res_len_below_the_limit_lets_the_answer_through() {
    let backend = greeter(parts(&[(b"hel", 0), (b"lo there", 300)]));
    let (port, _running) = listener("tcp-response-len-accept", backend, "\"inspect-delay 2s\", \"content reject if { res.len gt 20 }\"");
    assert_eq!(heard_by_client(port), b"hello there");
}

#[test]
fn payload_lv_waits_for_the_value_that_comes_later() {
    // A length byte of 5, then the value in two parts.
    let backend = greeter(parts(&[(b"\x05hel", 0), (b"lo", 300)]));
    let (port, _running) = listener("tcp-response-lv-reject", backend, "\"inspect-delay 2s\", \"content reject if { res.payload_lv(0,1) -m str hello }\"");
    assert_eq!(heard_by_client(port), b"");
}

#[test]
fn payload_lv_that_does_not_match_lets_the_answer_through() {
    let backend = greeter(parts(&[(b"\x05hel", 0), (b"xx", 300)]));
    let (port, _running) = listener("tcp-response-lv-accept", backend, "\"inspect-delay 2s\", \"content reject if { res.payload_lv(0,1) -m str hello }\"");
    assert_eq!(heard_by_client(port), b"\x05helxx");
}

#[test]
fn ssl_hello_type_of_a_server_hello_is_2() {
    // A TLS record with one handshake message: ServerHello (2).
    let record: &[u8] = &[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00];
    let backend = greeter(parts(&[(record, 0)]));
    let (port, _running) = listener("tcp-response-hello-reject", backend, "\"content reject if { res.ssl_hello_type eq 2 }\"");
    assert_eq!(heard_by_client(port), b"");
    let backend = greeter(parts(&[(record, 0)]));
    let (port, _running) = listener("tcp-response-hello-accept", backend, "\"content reject if { res.ssl_hello_type eq 1 }\"");
    assert_eq!(heard_by_client(port), record);
}
