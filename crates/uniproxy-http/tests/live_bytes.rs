//! What a client tracks counts its bytes while they move: a rule sees a long transfer before that is over.

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::time::Duration;

use crate::support;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

const BODY: usize = 300_000;

/// A site that tracks its clients, and tells at `/count` what has come from them and gone to them.
fn site(to: SocketAddr, more: &str) -> String {
    format!(
        "bandwidth: {{ slow: {{ download: 100000b/s }} }}\nstick_tables:\n  t: {{ type: ip, size: 1k, expire: 5m, store: [\"bytes_in_rate(1h)\", \"bytes_out_rate(1h)\"] }}\nsites:\n  a.test:\n    to: \"{to}\"\n    health: off\n{more}    http_request:\n      - \"return status 200 content-type text/plain lf-string '%[src_bytes_in_rate(t)] %[src_bytes_out_rate(t)]' if {{ path /count }}\"\n      - \"track-sc0 src table t\"\n"
    )
}

/// From the clients, and to them: within its first hour a rate per hour is all that there has been.
fn counted(p: SocketAddr) -> (usize, usize) {
    let body = String::from_utf8(one(p, b"GET /count HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap().body).unwrap();
    let (up, down) = body.split_once(' ').unwrap_or_else(|| panic!("{body}"));
    (up.parse().unwrap(), down.parse().unwrap())
}

#[test]
fn a_download_is_counted_while_it_goes_and_once() {
    rt::block_on(async {
        let b = backend(|_| ok(&"x".repeat(BODY)));
        let p = proxy(&site(b.addr, "    bandwidth: slow\n"), HttpOptions::default());
        client(move || {
            let mut s = connect(p);
            s.write_all(b"GET /big HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").unwrap();
            std::thread::sleep(Duration::from_millis(1600));
            let (_, down) = counted(p);
            assert!((50_000..BODY - 20_000).contains(&down), "{down} of {BODY}");
            let mut all = Vec::new();
            s.read_to_end(&mut all).unwrap();
            assert!(all.len() > BODY);
            std::thread::sleep(Duration::from_millis(100));
            assert_eq!(counted(p).1, all.len(), "nothing is counted twice");
        })
        .await;
    });
}

#[test]
fn an_upload_is_counted_while_it_comes_and_once() {
    rt::block_on(async {
        let b = backend(|_| ok("got it"));
        let p = proxy(&site(b.addr, ""), HttpOptions::default());
        client(move || {
            let mut s = connect(p);
            let head = format!("POST /up HTTP/1.1\r\nHost: a.test\r\nContent-Length: {BODY}\r\n\r\n");
            s.write_all(head.as_bytes()).unwrap();
            s.write_all(&vec![b'x'; BODY / 2]).unwrap();
            std::thread::sleep(Duration::from_millis(1600));
            assert_eq!(counted(p).0, head.len() + BODY / 2);
            s.write_all(&vec![b'x'; BODY / 2]).unwrap();
            assert_eq!(read_resp(&mut s, &mut Vec::new(), false).unwrap().status, 200);
            std::thread::sleep(Duration::from_millis(100));
            assert_eq!(counted(p).0, head.len() + BODY);
        })
        .await;
    });
}

#[test]
fn a_tunnel_is_counted_while_it_is_open() {
    rt::block_on(async {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let to = l.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut got = [0; 4096];
            let _ = s.read(&mut got);
            s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n").unwrap();
            while let Ok(n @ 1..) = s.read(&mut got) {
                s.write_all(&got[..n]).unwrap();
            }
        });
        let p = proxy(&site(to, ""), HttpOptions::default());
        client(move || {
            let mut s = connect(p);
            s.write_all(b"GET /ws HTTP/1.1\r\nHost: a.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").unwrap();
            assert_eq!(read_resp(&mut s, &mut Vec::new(), true).unwrap().status, 101);
            std::thread::sleep(Duration::from_millis(1300));
            let (up, down) = counted(p);
            s.write_all(&[b'x'; 5000]).unwrap();
            s.read_exact(&mut [0; 5000]).unwrap();
            std::thread::sleep(Duration::from_millis(1300));
            assert_eq!(counted(p), (up + 5000, down + 5000), "it is open still");
        })
        .await;
    });
}
