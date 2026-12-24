//! The global `set_vars`: a process variable that is set before the first request is what the
//! rules of a site send, and an expression that reads a request stops the start.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::time::Duration;

use crate::support::{BIN, connect, free_port, start, write_config};

/// A backend that answers every request with an empty 200.
fn backend() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while matches!(s.read(&mut byte), Ok(1)) {
                    head.push(byte[0]);
                    if head.ends_with(b"\r\n\r\n") {
                        head.clear();
                        if s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    port
}

/// A site that sends `X-Edge` with the value of `proc.edge`. Returns the text and the port.
fn config(set_vars: &str, backend: u16) -> (String, u16) {
    let (port, admin) = (free_port(), free_port());
    let text = format!(
        "listen: {{http: \"127.0.0.1:{port}\", https: off, admin: \"127.0.0.1:{admin}\"}}\n{set_vars}sites:\n  \"*\":\n    tls: off\n    http_response:\n      - \"set-header X-Edge %[var(proc.edge)]\"\n    routes:\n      - name: app\n        path: \"/*\"\n        to: \"127.0.0.1:{backend}\"\n"
    );
    (text, port)
}

/// The whole answer to one request; empty while the program is not listening yet.
fn answer(port: u16) -> String {
    let mut s = connect(port);
    s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
    let mut said = String::new();
    let _ = s.read_to_string(&mut said);
    said
}

/// The answer once the program has one.
fn first_answer(port: u16) -> String {
    loop {
        let said = answer(port);
        if said.starts_with("HTTP/1.1 ") {
            return said;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_global_variable_is_sent_by_the_rules_of_the_first_request() {
    let (text, port) = config("set_vars:\n  - { name: proc.edge, fmt: \"edge-%[str(one)]\" }\n", backend());
    let _running = start(&write_config("global-vars-set", &text));
    let said = first_answer(port);
    assert!(said.to_ascii_lowercase().contains("x-edge: edge-one\r\n"), "{said}");
}

#[test]
fn an_expression_that_reads_a_request_stops_the_check_at_its_line() {
    let (text, _) = config("set_vars:\n  - { name: proc.edge, expr: \"req.hdr(host)\" }\n", backend());
    let path = write_config("global-vars-req", &text);
    let out = Command::new(BIN).arg("-c").arg(&path).arg("--check").output().unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("set_vars, proc.edge") && err.contains("req.hdr"), "{err}");
}

#[test]
fn a_global_limit_too_small_for_the_value_keeps_the_value_out() {
    let (text, port) = config(
        "limits: {vars: {global: 10}}\nset_vars:\n  - { name: proc.edge, fmt: \"edge-%[str(one)]\" }\n",
        backend(),
    );
    let _running = start(&write_config("global-vars-limit", &text));
    let said = first_answer(port);
    assert!(said.starts_with("HTTP/1.1 200"), "{said}");
    assert!(!said.contains("edge-one"), "{said}");
}
