//! `capture cookie <name> len <n>`: the cookie of the request and the `Set-Cookie` of the response
//! are kept, cut to `len`, and the log shows them as `%CC` and `%CS`.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::support::{connect, free_port, start, write_config};

/// Answers every request with a `Set-Cookie` of `sid`.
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
                        let answer = b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=response99; Path=/\r\nContent-Length: 0\r\n\r\n";
                        if s.write_all(answer).is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    port
}

/// The access log of a site that captures cookie `sid` (8 bytes) in both directions.
fn start_site(name: &str, format: &str) -> (PathBuf, u16, crate::support::Proc) {
    let (port, admin) = (free_port(), free_port());
    let file = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("capture-cookie-{name}.log"));
    let _ = std::fs::remove_file(&file);
    let text = format!(
        "listen: {{http: \"127.0.0.1:{port}\", https: off, admin: \"127.0.0.1:{admin}\"}}\n\
         log: {{access: \"{}\", format: \"{format}\"}}\n\
         sites:\n  app.test:\n    to: \"127.0.0.1:{}\"\n    health: off\n    tls: off\n\
         \x20   captures: {{request: [{{cookie: sid, len: 8}}], response: [{{cookie: sid, len: 8}}]}}\n",
        file.display(),
        backend()
    );
    let running = start(&write_config(name, &text));
    (file, port, running)
}

fn get(port: u16, cookie: Option<&str>) {
    let mut s = connect(port);
    let header = cookie.map_or(String::new(), |c| format!("Cookie: {c}\r\n"));
    s.write_all(format!("GET / HTTP/1.1\r\nHost: app.test\r\n{header}Connection: close\r\n\r\n").as_bytes()).unwrap();
    let mut said = String::new();
    let _ = s.read_to_string(&mut said);
    assert!(said.starts_with("HTTP/1.1 200"), "{said}");
}

fn first_line(file: &PathBuf) -> String {
    let started = Instant::now();
    loop {
        if let Some(line) = std::fs::read_to_string(file).ok().and_then(|t| t.lines().next().map(str::to_owned)) {
            return line;
        }
        assert!(started.elapsed() < Duration::from_secs(10), "no log line");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn the_request_and_response_cookies_are_logged_cut_to_the_declared_length() {
    let (file, port, _running) = start_site("both", "%CC %CS");
    get(port, Some("a=1; sid=reqvalue12; b=2"));
    assert_eq!(first_line(&file), "reqvalue response");
}

#[test]
fn a_missing_cookie_is_a_dash_in_the_log() {
    let (file, port, _running) = start_site("missing", "%CC %CS");
    get(port, Some("a=1"));
    assert_eq!(first_line(&file), "- response");
}
