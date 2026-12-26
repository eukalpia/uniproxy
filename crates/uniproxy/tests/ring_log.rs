//! A `ring` section end to end: the lines of a site go into the ring in its format, and the ring
//! sends them to a syslog server over TCP with octet counting.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

use crate::support::{connect, free_port, start, write_config};

/// The next octet-counted frame, or `None` when none comes within the time.
fn frame(stream: &mut TcpStream, within: Duration) -> Option<String> {
    stream.set_read_timeout(Some(within)).unwrap();
    let mut len = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(1) if byte[0] == b' ' => break,
            Ok(1) => len.push(byte[0]),
            _ => return None,
        }
    }
    let n: usize = std::str::from_utf8(&len).ok()?.parse().ok()?;
    let mut msg = vec![0u8; n];
    stream.read_exact(&mut msg).ok()?;
    Some(String::from_utf8_lossy(&msg).into_owned())
}

fn get(http: u16, host: &str, path: &str) {
    let mut s = connect(http);
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
    s.read_to_end(&mut Vec::new()).unwrap();
}

#[test]
fn the_lines_of_a_ring_reach_its_server_in_its_format() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let syslog = server.local_addr().unwrap().port();
    let http = free_port();
    let config = format!(
        "listen: {{ http: \"127.0.0.1:{http}\" }}\n\
         log: {{ access: off, format: \"%ST %HU\", targets: [\"ring@events local0\"] }}\n\
         rings:\n\
         \x20 events:\n\
         \x20   format: raw\n\
         \x20   size: 64k\n\
         \x20   servers:\n\
         \x20     syslog1: {{ address: \"127.0.0.1:{syslog}\", log_proto: octet-count }}\n\
         sites:\n\
         \x20 plain.test: {{ to: \"127.0.0.1:9\", health: off, tls: off }}\n"
    );
    let running = start(&write_config("ring-log", &config));

    // The ring sends what it gets once the server is connected; the first request may come before.
    server.set_nonblocking(false).unwrap();
    let (mut stream, _) = server.accept().unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut probes = 0;
    loop {
        assert!(Instant::now() < deadline, "no line reached the server");
        get(http, "plain.test", &format!("/probe{probes}"));
        probes += 1;
        if frame(&mut stream, Duration::from_millis(200)).is_some() {
            break;
        }
    }
    get(http, "plain.test", "/a");
    let mut got = Vec::new();
    while got.iter().all(|line: &String| !line.ends_with(" /a")) {
        match frame(&mut stream, Duration::from_secs(10)) {
            Some(line) => got.push(line),
            None => panic!("no line for /a in {got:?}"),
        }
    }
    drop(running);
    let line = got.last().unwrap();
    assert_eq!(line, "503 /a", "the ring format is raw: only the message, as the access line made it");
}

/// The server comes back just when the proxy is told to stop: it gets what the ring has for it.
#[test]
fn the_last_lines_of_a_ring_are_sent_before_the_end() {
    let (http, syslog) = (free_port(), free_port());
    let config = format!(
        "listen: {{ http: \"127.0.0.1:{http}\" }}\n\
         log: {{ access: off, format: \"%ST %HU\", targets: [\"ring@events local0\"] }}\n\
         rings: {{ events: {{ format: raw, size: 64k, servers: {{ syslog1: {{ address: \"127.0.0.1:{syslog}\", log_proto: octet-count }} }} }} }}\n\
         sites:\n  plain.test: {{ tls: off, routes: [{{ redirect: {{ to: \"https://b.test/\", code: 302 }} }}] }}\n"
    );
    let mut running = start(&write_config("ring-last", &config));
    (0..20).for_each(|n| get(http, "plain.test", &format!("/last{n}")));
    let server = TcpListener::bind(("127.0.0.1", syslog)).unwrap();
    crate::support::master::kill("-TERM", running.0.id());
    let since = Instant::now();
    server.set_nonblocking(true).unwrap();
    let mut stream = loop {
        match server.accept() {
            Ok((stream, _)) => break stream,
            Err(_) => assert!(since.elapsed() < Duration::from_secs(5), "the lines are lost"),
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    stream.set_nonblocking(false).unwrap();
    let mut got: Vec<String> = std::iter::from_fn(|| frame(&mut stream, Duration::from_secs(5))).collect();
    let mut all: Vec<String> = (0..20).map(|n| format!("302 /last{n}")).collect();
    // (Every thread has written its own.)
    got.sort();
    all.sort();
    assert_eq!(got, all);
    assert!(running.0.wait().unwrap().success() && since.elapsed() < Duration::from_secs(4), "{:?}", since.elapsed());
}
