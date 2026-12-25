//! `tcp-request content accept if a !b` before `reject if c || d` (HAProxy's rules on the content of
//! a connection, run for each request of a `mode http` frontend): imported, started, and one request
//! for each of the 16 values of a, b, c and d. The rule rejects a request exactly when (c or d) and
//! not (a and not b) hold.

use crate::support;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

use support::{connect, free_port, start, write_config};

/// A server that answers every request with `ok`, closing the connection.
fn http_ok() -> u16 {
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
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                        return;
                    }
                }
            });
        }
    });
    port
}

/// Sends a request with the headers of the flags that are set, and says whether it was answered.
fn answered(listen: u16, flags: [bool; 4]) -> bool {
    let mut head = String::from("GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n");
    for (name, on) in ["x-a", "x-b", "x-c", "x-d"].iter().zip(flags) {
        if on {
            head.push_str(&format!("{name}: 1\r\n"));
        }
    }
    head.push_str("\r\n");
    let mut s = connect(listen);
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(head.as_bytes()).unwrap();
    let mut said = Vec::new();
    let _ = s.read_to_end(&mut said);
    said.starts_with(b"HTTP/1.1 200")
}

#[test]
fn accept_with_a_negated_term_is_written_out_and_rejects_exactly_what_it_should() {
    let (listen, backend) = (free_port(), http_ok());
    let haproxy = format!(
        "frontend web\n\
         \x20   mode http\n\
         \x20   bind 127.0.0.1:{listen}\n\
         \x20   acl a hdr(x-a) -m found\n\
         \x20   acl b hdr(x-b) -m found\n\
         \x20   acl c hdr(x-c) -m found\n\
         \x20   acl d hdr(x-d) -m found\n\
         \x20   tcp-request content accept if a !b\n\
         \x20   tcp-request content reject if c || d\n\
         \x20   default_backend app\n\
         backend app\n\
         \x20   mode http\n\
         \x20   server s1 127.0.0.1:{backend}\n"
    );
    let converted = uniproxy_import::convert(&haproxy, "haproxy.cfg", None);
    let yaml = converted.yaml.unwrap_or_else(|| panic!("does not convert: {:?}", converted.diagnostics));
    let _running = start(&write_config("tcp-content-negation", &yaml));
    for bits in 0..16u8 {
        let flags = [bits & 1 != 0, bits & 2 != 0, bits & 4 != 0, bits & 8 != 0];
        let [a, b, c, d] = flags;
        // reject if (c || d) && !(a && !b), that is (c || d) && (!a || b)
        let rejected = (c || d) && !(a && !b);
        assert_eq!(answered(listen, flags), !rejected, "a={a} b={b} c={c} d={d}\n{yaml}");
    }
}
