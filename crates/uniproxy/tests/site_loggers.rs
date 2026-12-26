//! Over HTTP: a `do-log ... to <list>` of a site writes its line to the list only, and a profile with a
//! `tag` writes its line under that tag, while the site's own line stays in the access log.

use std::io::{Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::support::{connect, free_port, start, write_config};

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

fn get(port: u16, path: &str) {
    let mut s = connect(port);
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
    let mut said = String::new();
    let _ = s.read_to_string(&mut said);
    assert!(said.starts_with("HTTP/1.1 200"), "{said}");
}

/// The text of the next syslog datagram.
fn told(syslog: &UdpSocket) -> String {
    let mut buf = [0u8; 2048];
    let n = syslog.recv(&mut buf).unwrap();
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

/// The lines of the access log once it has `n` of them.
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

/// A site for `app.test` with `rule` in its request rules, a list `audit` to a syslog socket, and the
/// given profiles; the access log goes to a file, and to the syslog socket too when `global_udp`.
fn site(name: &str, syslog: &UdpSocket, profiles: &str, rule: &str, global_udp: bool) -> (PathBuf, crate::support::Proc, u16) {
    let (port, admin) = (free_port(), free_port());
    let file = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("site-loggers-{name}.log"));
    let _ = std::fs::remove_file(&file);
    let global = if global_udp { format!(", targets: [\"udp@{} local0\"]", syslog.local_addr().unwrap()) } else { String::new() };
    let text = format!(
        "listen: {{http: \"127.0.0.1:{port}\", https: off, admin: \"127.0.0.1:{admin}\"}}\n\
         log: {{access: \"{}\", format: \"%HU\"{global}}}\n\
         loggers:\n  audit:\n    - \"udp@{} local0\"\n\
         log_profiles:\n{profiles}\
         sites:\n  app.test:\n    to: \"127.0.0.1:{}\"\n    health: off\n    tls: off\n    http_request: [{rule}]\n",
        file.display(),
        syslog.local_addr().unwrap(),
        backend()
    );
    let proc_ = start(&write_config(name, &text));
    (file, proc_, port)
}

#[test]
fn a_do_log_to_a_list_writes_its_line_to_the_list_only() {
    let syslog = UdpSocket::bind("127.0.0.1:0").unwrap();
    syslog.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let profiles = "  audit:\n    steps: {http_request: {format: \"REQ %HU\"}}\n";
    let (file, _running, port) = site("to", &syslog, profiles, "\"do-log profile audit to audit\"", false);
    get(port, "/one");
    let datagram = told(&syslog);
    assert!(datagram.contains("REQ /one"), "{datagram}");
    // The site's own line is still written once; the do-log line went to the list only.
    assert_eq!(lines_of(&file, 1), ["/one"]);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(std::fs::read_to_string(&file).unwrap().lines().count(), 1);
}

#[test]
fn a_profile_tag_of_a_site_names_its_line_in_syslog() {
    let syslog = UdpSocket::bind("127.0.0.1:0").unwrap();
    syslog.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let profiles = "  tagged:\n    tag: siteaudit\n    steps: {http_request: {format: \"TAGGED %HU\"}}\n";
    let (file, _running, port) = site("tag", &syslog, profiles, "\"do-log profile tagged\"", true);
    get(port, "/two");
    // Each handle has its own ring: the two datagrams may come in either order.
    let (first, second) = (told(&syslog), told(&syslog));
    let tagged = [&first, &second].iter().any(|d| d.contains("siteaudit") && d.contains("TAGGED /two"));
    let own = [&first, &second].iter().any(|d| d.contains("uniproxy") && d.contains("/two") && !d.contains("TAGGED"));
    assert!(tagged && own, "{first} / {second}");
    // The tag is for syslog; the file is the log of the site, and has both lines.
    let mut lines = lines_of(&file, 2);
    lines.sort();
    assert_eq!(lines, ["/two", "TAGGED /two"]);
}
