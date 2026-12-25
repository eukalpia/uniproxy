//! `do-log`: a rule writes a line of the access log of its own, with the format of its profile
//! (`log_profiles`), or the site's line without one; `drop` writes nothing.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use crate::support::{BIN, connect, free_port, start, write_config};

/// Answers every request with an empty 200.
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

/// A site for `app.test` with the given rules, a profile `audit` that writes `REQ %HU` for requests
/// and nothing for responses, and an access log in a file of its own.
fn config(name: &str, request: &str, response: &str) -> (PathBuf, PathBuf, u16) {
    let (port, admin) = (free_port(), free_port());
    let file = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("do-log-{name}.log"));
    let _ = std::fs::remove_file(&file);
    let text = format!(
        "listen: {{http: \"127.0.0.1:{port}\", https: off, admin: \"127.0.0.1:{admin}\"}}\n\
         log: {{access: \"{}\", format: \"%HU\"}}\n\
         log_profiles:\n  audit:\n    http_request: {{format: \"REQ %HU\"}}\n    http_response: {{drop: true}}\n\
         sites:\n  app.test:\n    to: \"127.0.0.1:{}\"\n    health: off\n    tls: off\n\
         \x20   http_request: [{request}]\n    http_response: [{response}]\n",
        file.display(),
        backend()
    );
    (file, write_config(name, &text), port)
}

fn get(port: u16, path: &str) {
    let mut s = connect(port);
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
    let mut said = String::new();
    let _ = s.read_to_string(&mut said);
    assert!(said.starts_with("HTTP/1.1 200"), "{said}");
}

/// The lines of `file` once it has `n` of them.
fn lines_of(file: &PathBuf, n: usize) -> Vec<String> {
    let started = Instant::now();
    loop {
        let text = std::fs::read_to_string(file).unwrap_or_default();
        let lines: Vec<String> = text.lines().map(str::to_owned).collect();
        if lines.len() >= n || started.elapsed() > Duration::from_secs(10) {
            return lines;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_do_log_in_a_request_rule_writes_its_profile_line_before_the_request_line() {
    let (file, path, port) = config("profile", "\"do-log profile audit\"", "\"do-log profile audit\"");
    let _running = start(&path);
    get(port, "/one");
    let lines = lines_of(&file, 2);
    assert_eq!(lines, ["REQ /one", "/one"], "the response's profile drops its line");
}

#[test]
fn a_do_log_without_a_profile_writes_the_site_line_again() {
    let (file, path, port) = config("plain", "\"do-log\"", "");
    let _running = start(&path);
    get(port, "/two");
    assert_eq!(lines_of(&file, 2), ["/two", "/two"]);
}

#[test]
fn a_site_without_do_log_writes_one_line_per_request() {
    let (file, path, port) = config("none", "", "");
    let _running = start(&path);
    get(port, "/three");
    assert_eq!(lines_of(&file, 1), ["/three"]);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(std::fs::read_to_string(&file).unwrap().lines().count(), 1);
}

#[test]
fn a_do_log_naming_no_profile_stops_the_start_at_its_line() {
    let (_, path, _) = config("missing", "\"do-log profile nosuch\"", "");
    let out = Command::new(BIN).arg("-c").arg(&path).arg("--check").output().unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("нет секции log_profiles \"nosuch\""), "{err}");
}
