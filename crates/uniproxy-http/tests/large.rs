//! Bodies larger than any buffer, in every framing, and heads of every size before them.

use std::io::{Read, Write};
use std::net::SocketAddr;

use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

use crate::support::h2c::Client;
use crate::support::{backend, client, connect, one, proxy, read_resp, site};

fn pattern(len: usize, period: usize) -> Vec<u8> {
    (0..len).map(|i| (i % period) as u8).collect()
}

fn with_length(body: &[u8]) -> Vec<u8> {
    [format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len()).as_bytes(), body].concat()
}

/// In chunks of `size` bytes.
fn chunked(body: &[u8], size: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for part in body.chunks(size) {
        out.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
        out.extend_from_slice(part);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

/// A server that ends its answer by closing.
fn closing_server(body: Vec<u8>) -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut request = [0u8; 4096];
            let _ = s.read(&mut request);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n");
            let _ = s.write_all(&body);
        }
    });
    addr
}

#[test]
fn answers_in_every_framing_arrive_whole() {
    rt::block_on(async {
        let body = pattern(3_000_000, 251);
        let want = body.clone();
        let answers = [with_length(&body), [b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n".to_vec(), chunked(&body, 100_000)].concat()];
        let b = backend(move |r| answers[usize::from(r.head.starts_with("GET /chunked "))].clone());
        let yaml = format!("sites:\n{}{}", site("a.test", b.addr), site("b.test", closing_server(body)));
        let p = proxy(&yaml, HttpOptions::default());
        client(move || {
            let mut s = connect(p);
            let mut pending = Vec::new();
            // One connection: nothing of an answer may be left over for the next.
            for path in ["/length", "/chunked", "/length"] {
                s.write_all(format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n\r\n").as_bytes()).unwrap();
                let r = read_resp(&mut s, &mut pending, false).unwrap();
                assert!(r.status == 200 && r.body == want, "{path}: {} of {} bytes", r.body.len(), want.len());
            }
            let r = one(p, b"GET / HTTP/1.1\r\nHost: b.test\r\n\r\n").unwrap();
            assert!(r.body == want, "until close: {} bytes", r.body.len());
            let mut c = Client::connect(p);
            for (host, path) in [("a.test", "/length"), ("a.test", "/chunked"), ("b.test", "/")] {
                let id = c.send("GET", host, path, &[], None);
                assert!(c.read(id).body == want, "HTTP/2 {host}{path}");
            }
        })
        .await;
    });
}

#[test]
fn uploads_in_every_framing_arrive_whole_and_what_follows_is_the_next_request() {
    rt::block_on(async {
        let b = backend(|r| with_length(r.body.len().to_string().as_bytes()));
        let p = proxy(&format!("sites:\n{}", site("a.test", b.addr)), HttpOptions::default());
        let sent = pattern(3_000_000, 241);
        let body = sent.clone();
        client(move || {
            let mut s = connect(p);
            let mut all = format!("POST / HTTP/1.1\r\nHost: a.test\r\ncontent-length: {}\r\n\r\n", body.len()).into_bytes();
            all.extend_from_slice(&body);
            all.extend_from_slice(b"POST / HTTP/1.1\r\nHost: a.test\r\ntransfer-encoding: chunked\r\n\r\n");
            all.extend_from_slice(&chunked(&body, 70_000));
            all.extend_from_slice(b"GET /last HTTP/1.1\r\nHost: a.test\r\n\r\n");
            let mut w = s.try_clone().unwrap();
            let writer = std::thread::spawn(move || w.write_all(&all).unwrap());
            let mut pending = Vec::new();
            for want in ["3000000", "3000000", "0"] {
                let r = read_resp(&mut s, &mut pending, false).unwrap();
                assert_eq!((r.status, String::from_utf8_lossy(&r.body).as_ref()), (200, want));
            }
            writer.join().unwrap();
        })
        .await;
        let seen = b.seen.borrow();
        assert!(seen[0].body == sent && seen[1].body == sent);
        assert!(seen[2].head.starts_with("GET /last "));
    });
}

/// The head of an answer is written into the place of the server's, if it fits there.
#[test]
fn a_head_of_any_length_goes_before_its_body() {
    rt::block_on(async {
        for (added, len) in [(0, 0), (0, 10), (1, 10), (40, 10), (4_000, 10), (4_000, 15_000), (0, 40_000), (4_000, 40_000)] {
            let body = pattern(len, 239);
            let want = body.clone();
            let b = backend(move |_| with_length(&body));
            let rule = if added == 0 { "del-header content-type".to_string() } else { format!("set-header X-Long {}", "v".repeat(added)) };
            let p = proxy(&format!("sites:\n{}    http_response:\n      - \"{rule}\"\n", site("a.test", b.addr)), HttpOptions::default());
            client(move || {
                let mut s = connect(p);
                let mut pending = Vec::new();
                for _ in 0..3 {
                    s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
                    let r = read_resp(&mut s, &mut pending, false).unwrap();
                    assert!(r.status == 200 && r.body == want, "{added} {len}: {} bytes", r.body.len());
                    assert_eq!(r.header("x-long").map_or(0, |v| v.len()), added);
                    assert!(pending.is_empty());
                }
            })
            .await;
            assert_eq!(b.connections.get(), 1);
        }
    });
}
