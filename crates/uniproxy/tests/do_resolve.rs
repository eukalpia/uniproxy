//! `do-resolve`: a rule looks a name up in a `resolvers` section and keeps the address in a variable.
//! A real client, a real DNS server, and the program in between.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::time::{Duration, Instant};

use crate::name_server::{NameServer, Zone, a};
use crate::support::{BIN, connect, free_port, start, write_config};

/// Answers every request with an empty 200.
fn backend() -> u16 {
    counted_backend().0
}

/// As [`backend`], and how many requests it has been sent.
fn counted_backend() -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    let seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = seen.clone();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let counter = counter.clone();
            std::thread::spawn(move || {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while matches!(s.read(&mut byte), Ok(1)) {
                    head.push(byte[0]);
                    if head.ends_with(b"\r\n\r\n") {
                        head.clear();
                        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        if s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    (port, seen)
}

/// A site for `app.test` that sends the variable `txn.ip` back as `X-Ip`, and the `resolvers`
/// section `mydns` with the name server. `rule` is the `do-resolve` line.
fn config(dns: &NameServer, rule: &str, timeout: &str, backend: u16) -> (String, u16) {
    let (port, admin) = (free_port(), free_port());
    let text = format!(
        "listen: {{http: \"127.0.0.1:{port}\", https: off, admin: \"127.0.0.1:{admin}\"}}\n\
         resolvers:\n  mydns:\n    servers: [\"{}\"]\n    timeout: {timeout}\n    hold: {{valid: 1m}}\n\
         sites:\n  \"*\":\n    to: \"127.0.0.1:{backend}\"\n    health: off\n    tls: off\n\
         \x20   http_request: [\"{rule}\"]\n    http_response: [\"set-header X-Ip %[var(txn.ip)]\"]\n",
        dns.addr
    );
    (text, port)
}

/// The answer to a request for `host`; empty while the program is not listening.
fn answer(port: u16, host: &str) -> String {
    let mut s = connect(port);
    s.write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
    let mut said = String::new();
    let _ = s.read_to_string(&mut said);
    said
}

/// The value of the `X-Ip` header of `said`; the empty string when it is sent empty.
fn ip_of(said: &str) -> Option<String> {
    said.lines().find_map(|l| l.strip_prefix("X-Ip:").or_else(|| l.strip_prefix("x-ip:")).map(|v| v.trim().to_string()))
}

/// The answer once the program has one.
fn first_answer(port: u16, host: &str) -> String {
    let started = Instant::now();
    loop {
        let said = answer(port, host);
        if said.starts_with("HTTP/1.1 ") {
            return said;
        }
        assert!(started.elapsed() < Duration::from_secs(10), "no answer");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn dns_with_app() -> NameServer {
    NameServer::start(Zone::from([("app.test", vec![a([127, 0, 0, 1])])]))
}

#[test]
fn the_address_is_found_and_sent_back_with_the_answer() {
    let dns = dns_with_app();
    let (text, port) = config(&dns, "do-resolve(txn.ip,mydns,ipv4) hdr(host),host_only", "1s", backend());
    let _running = start(&write_config("do-resolve-found", &text));
    let said = first_answer(port, "app.test");
    assert!(said.starts_with("HTTP/1.1 200"), "{said}");
    assert_eq!(ip_of(&said).as_deref(), Some("127.0.0.1"), "{said}");
}

#[test]
fn a_name_without_an_address_leaves_the_variable_unset_and_the_request_goes_on() {
    let dns = dns_with_app();
    let (text, port) = config(&dns, "do-resolve(txn.ip,mydns,ipv4) hdr(host),host_only", "1s", backend());
    let _running = start(&write_config("do-resolve-nx", &text));
    let said = first_answer(port, "nobody.test");
    assert!(said.starts_with("HTTP/1.1 200"), "{said}");
    assert_eq!(ip_of(&said).as_deref(), Some(""), "the variable is not set: {said}");
}

#[test]
fn a_good_answer_is_kept_for_hold_valid_and_asked_once() {
    let dns = dns_with_app();
    let (text, port) = config(&dns, "do-resolve(txn.ip,mydns,ipv4) hdr(host),host_only", "1s", backend());
    let _running = start(&write_config("do-resolve-cache", &text));
    for _ in 0..3 {
        let said = first_answer(port, "app.test");
        assert_eq!(ip_of(&said).as_deref(), Some("127.0.0.1"), "{said}");
    }
    let queries = dns.ports().len();
    assert_eq!(queries, 1, "the name is asked once, then from the cache");
}

#[test]
fn a_name_that_is_too_long_is_not_asked_for() {
    let dns = dns_with_app();
    let (text, port) = config(&dns, "do-resolve(txn.ip,mydns,ipv4) hdr(host),host_only", "1s", backend());
    let _running = start(&write_config("do-resolve-long", &text));
    let long = format!("{}.test", "a".repeat(300));
    let said = first_answer(port, &long);
    assert_eq!(ip_of(&said).as_deref(), Some(""), "{said}");
    assert_eq!(dns.ports().len(), 0, "a name of more than 253 bytes is not sent to the servers");
}

#[test]
fn a_silent_name_server_costs_the_request_only_its_timeout() {
    let dns = dns_with_app();
    dns.stop_answering();
    let (text, port) = config(&dns, "do-resolve(txn.ip,mydns,ipv4) hdr(host),host_only", "200ms", backend());
    let _running = start(&write_config("do-resolve-silent", &text));
    let started = Instant::now();
    let said = first_answer(port, "app.test");
    assert!(said.starts_with("HTTP/1.1 200"), "{said}");
    assert_eq!(ip_of(&said).as_deref(), Some(""), "{said}");
    assert!(started.elapsed() < Duration::from_secs(8), "the wait is bounded by the resolver's timeouts");
}

#[test]
fn a_rule_that_names_no_resolvers_section_stops_the_start_at_its_line() {
    let dns = dns_with_app();
    let (text, _) = config(&dns, "do-resolve(txn.ip,nosuch,ipv4) hdr(host),host_only", "1s", backend());
    let path = write_config("do-resolve-missing", &text);
    let out = Command::new(BIN).arg("-c").arg(&path).arg("--check").output().unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("нет секции resolvers \"nosuch\""), "{err}");
}

/// A TCP listener whose content rules look `app.test` up, and that is answered with `greeting`
/// by the backend when the connection is let through.
fn tcp_config(dns: &NameServer, rule: &str, greeting: u16) -> (String, u16) {
    let port = free_port();
    let text = format!(
        "resolvers:\n  mydns:\n    servers: [\"{}\"]\n    timeout: 1s\n\
         tcp:\n  - listen: \"127.0.0.1:{port}\"\n    to: [\"127.0.0.1:{greeting}\"]\n    health: off\n\
         \x20   tcp_request: [\"{rule}\", \"content reject unless {{ var(sess.ip) -m found }}\"]\n",
        dns.addr
    );
    (text, port)
}

/// What the listener says to a client that connects: empty when it has rejected the connection.
fn heard(port: u16) -> String {
    let mut s = connect(port);
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut said = String::new();
    let _ = s.read_to_string(&mut said);
    said
}

#[test]
fn a_tcp_content_rule_waits_for_the_address_and_lets_a_known_name_through() {
    let dns = dns_with_app();
    let (text, port) = tcp_config(&dns, "content do-resolve(sess.ip,mydns,ipv4) str(app.test)", greeter_port("hello"));
    let _running = start(&write_config("do-resolve-tcp-known", &text));
    let started = Instant::now();
    loop {
        let said = heard(port);
        if said == "hello" {
            break;
        }
        assert!(started.elapsed() < Duration::from_secs(10), "no greeting, got {said:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(dns.ports().len(), 1, "the name is asked once");
}

#[test]
fn a_tcp_content_rule_rejects_a_name_without_an_address_after_its_lookup() {
    let dns = dns_with_app();
    let (text, port) = tcp_config(&dns, "content do-resolve(sess.ip,mydns,ipv4) str(nobody.test)", greeter_port("hello"));
    let _running = start(&write_config("do-resolve-tcp-unknown", &text));
    // Read until the program closes the connection: nothing.
    let said = heard(port);
    assert_eq!(said, "", "the connection is rejected, the backend never answers");
    // HAProxy asks the other family after NXDOMAIN and retries, so there are several queries; the
    // point is that they came before the rejection.
    assert!(!dns.ports().is_empty(), "the rule waited for the answer");
}

/// Says `text` to whoever connects; the port it listens on.
fn greeter_port(text: &'static str) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let _ = s.write_all(text.as_bytes());
        }
    });
    port
}

#[test]
fn a_client_that_leaves_during_a_lookup_is_not_sent_on() {
    // The name server is silent, so the lookup takes its whole time. The client is gone long before
    // the proxy would have gone on to the backend.
    let dns = dns_with_app();
    dns.stop_answering();
    let (backend, sent) = counted_backend();
    let (text, port) = config(&dns, "do-resolve(txn.ip,mydns,ipv4) hdr(host),host_only", "500ms", backend);
    let _running = start(&write_config("do-resolve-leave", &text));
    let mut s = connect(port);
    s.write_all(b"GET / HTTP/1.1\r\nHost: app.test\r\n\r\n").unwrap();
    std::thread::sleep(Duration::from_millis(100));
    drop(s);
    // Long enough for the lookup to end and for the request to reach the backend, if it were going on.
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 0, "the request was sent on after the client left");
}

#[test]
fn an_http2_stream_reset_during_a_lookup_ends_the_request() {
    // HTTP/2 ends the exchange when its stream is reset: the rules of a waiting request are not
    // carried on, and the backend never sees it.
    let dns = dns_with_app();
    dns.stop_answering();
    let (backend, sent) = counted_backend();
    let (text, port) = config(&dns, "do-resolve(txn.ip,mydns,ipv4) hdr(host),host_only", "500ms", backend);
    let _running = start(&write_config("do-resolve-h2-reset", &text));
    let started = Instant::now();
    let mut client = loop {
        match std::net::TcpStream::connect(("127.0.0.1", port)) {
            Ok(_) => break crate::h2c::Client::connect(([127, 0, 0, 1], port).into()),
            Err(e) => assert!(started.elapsed() < Duration::from_secs(10), "{e}"),
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let sid = client.send("GET", "app.test", "/", &[], None);
    std::thread::sleep(Duration::from_millis(100));
    client.reset(sid);
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 0, "the reset stream was sent on");
}
