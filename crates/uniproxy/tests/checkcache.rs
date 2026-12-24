//! `option checkcache`: a cookie on a response that a cache could keep is not sent to the client.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

use crate::support::{connect, free_port, start, write_config};

/// A backend that answers every request with `head` and an empty body.
fn backend(head: &'static str) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                let mut head_seen = Vec::new();
                let mut byte = [0u8; 1];
                while matches!(s.read(&mut byte), Ok(1)) {
                    head_seen.push(byte[0]);
                    if head_seen.ends_with(b"\r\n\r\n") {
                        head_seen.clear();
                        if s.write_all(head.as_bytes()).is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    port
}

/// A site on the backend, with `options` in its route. Returns the text and the port.
fn config(options: &str, backend: u16) -> (String, u16) {
    let (port, admin) = (free_port(), free_port());
    let text = format!(
        "listen: {{http: \"127.0.0.1:{port}\", https: off, admin: \"127.0.0.1:{admin}\"}}\nsites:\n  \"*\":\n    tls: off\n    routes:\n      - name: app\n        path: \"/*\"\n        to: \"127.0.0.1:{backend}\"\n        {options}\n"
    );
    (text, port)
}

/// The whole answer to one GET; empty while the program is not listening yet.
fn answer(port: u16) -> String {
    let mut s = connect(port);
    s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
    let mut said = String::new();
    let _ = s.read_to_string(&mut said);
    said
}

fn first_answer(port: u16) -> String {
    loop {
        let said = answer(port);
        if said.starts_with("HTTP/1.1 ") {
            return said;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

const CACHED_COOKIE: &str = "HTTP/1.1 200 OK\r\nSet-Cookie: sid=1\r\nCache-Control: public, max-age=60\r\nContent-Length: 0\r\n\r\n";

#[test]
fn a_cookie_on_a_cacheable_response_is_not_sent_with_the_option() {
    let (text, port) = config("checkcache: true", backend(CACHED_COOKIE));
    let _running = start(&write_config("checkcache-on", &text));
    let said = first_answer(port);
    assert!(said.starts_with("HTTP/1.1 502"), "{said}");
    assert!(!said.to_ascii_lowercase().contains("set-cookie"), "{said}");
}

#[test]
fn without_the_option_the_response_goes_as_it_is() {
    let (text, port) = config("checkcache: false", backend(CACHED_COOKIE));
    let _running = start(&write_config("checkcache-off", &text));
    let said = first_answer(port);
    assert!(said.starts_with("HTTP/1.1 200"), "{said}");
    assert!(said.to_ascii_lowercase().contains("set-cookie: sid=1"), "{said}");
}

#[test]
fn a_cookie_that_is_not_cacheable_is_sent_with_the_option() {
    let head = "HTTP/1.1 200 OK\r\nSet-Cookie: sid=1\r\nCache-Control: private, max-age=60\r\nContent-Length: 0\r\n\r\n";
    let (text, port) = config("checkcache: true", backend(head));
    let _running = start(&write_config("checkcache-private", &text));
    let said = first_answer(port);
    assert!(said.starts_with("HTTP/1.1 200"), "{said}");
}

#[test]
fn what_counts_is_the_response_as_the_rules_left_it() {
    for (rule, status) in [("set-header Cache-Control private", "200"), ("del-header Set-Cookie", "200"), ("set-header X-Seen yes", "502")] {
        let head = "HTTP/1.1 200 OK\r\nSet-Cookie: sid=1\r\nCache-Control: max-age=60\r\nContent-Length: 0\r\n\r\n";
        let (text, port) = config(&format!("checkcache: true\n        http_response: [\"{rule}\"]"), backend(head));
        let _running = start(&write_config("checkcache-rules", &text));
        let said = first_answer(port);
        assert!(said.starts_with(&format!("HTTP/1.1 {status}")), "{rule}: {said}");
    }
}
