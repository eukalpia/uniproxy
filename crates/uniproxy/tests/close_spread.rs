//! `run.close_spread`: at a graceful stop the clients lose their connections one after another.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::time::{Duration, Instant};

use crate::support::*;

const CLIENTS: usize = 24;

/// Asks for `path` on `s` until an answer says that it was the last one; when that was.
fn ask_until_the_end(mut s: TcpStream, path: &str) -> Instant {
    let mut buf = [0u8; 4096];
    loop {
        s.write_all(format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n\r\n").as_bytes()).unwrap();
        let n = s.read(&mut buf).unwrap();
        let answer = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
        assert!(answer.starts_with("http/1.1 200"), "{answer}");
        if answer.contains("connection: close") {
            return Instant::now();
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A server that answers every request with "hi", for as long as the proxy asks.
fn server() -> std::net::SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for mut s in l.incoming().map_while(Result::ok) {
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while s.read(&mut buf).is_ok_and(|n| n > 0) && s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi").is_ok() {}
            });
        }
    });
    addr
}

/// Answers of a server and of the proxy itself end the connection alike.
#[test]
fn a_stop_ends_the_connections_over_the_given_time() {
    let port = free_port();
    let config = write_config(
        "close-spread",
        &format!(
            "run: {{ close_spread: 2s }}\nlisten: {{ http: \"127.0.0.1:{port}\" }}\nlog: {{ access: off }}\nsites:\n  a.test:\n    tls: off\n    to: \"{}\"\n    health: off\n    http_request: [\"return status 200 content-type text/plain string hi if {{ path /own }}\"]\n",
            server()
        ),
    );
    let mut proxy = start(&config);
    let clients: Vec<_> = (0..CLIENTS)
        .map(|n| {
            let s = connect(port);
            std::thread::spawn(move || ask_until_the_end(s, if n % 2 == 0 { "/" } else { "/own" }))
        })
        .collect();
    std::thread::sleep(Duration::from_millis(300));
    assert!(clients.iter().all(|c| !c.is_finished()), "a connection ended before the stop");
    assert!(Command::new("kill").args(["-TERM", &proxy.0.id().to_string()]).status().unwrap().success());
    let mut ends: [Vec<Instant>; 2] = Default::default();
    for (n, c) in clients.into_iter().enumerate() {
        ends[n % 2].push(c.join().unwrap());
    }
    for ends in ends {
        let apart = *ends.iter().max().unwrap() - *ends.iter().min().unwrap();
        assert!(apart > Duration::from_secs(1), "all ended within {apart:?}");
    }
    assert_eq!(proxy.0.wait().unwrap().code(), Some(0));
}
