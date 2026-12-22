//! Request options and defaults on the wire: `Forwarded`, trailers, the h2c upgrade, and
//! `timeouts.tunnel`.

mod support;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener as StdListener};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

/// One connection to a raw backend that records the exact bytes it received. It reads a request
/// up to its end (the head, or the chunked body's last chunk and trailers), then answers `reply`
/// and closes. The recording is shared with the test.
fn raw_backend(reply: &'static [u8]) -> (SocketAddr, Arc<Mutex<Vec<u8>>>) {
    let l = StdListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let got = Arc::new(Mutex::new(Vec::new()));
    let g = got.clone();
    std::thread::spawn(move || {
        let Ok((mut s, _)) = l.accept() else { return };
        s.set_read_timeout(Some(Duration::from_secs(5))).ok();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = match s.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            buf.extend_from_slice(&chunk[..n]);
            if request_complete(&buf) {
                break;
            }
        }
        *g.lock().unwrap() = buf;
        let _ = s.write_all(reply);
    });
    (addr, got)
}

/// Is the request (head and body) complete? Chunked requests end at the blank line after `0`.
fn request_complete(buf: &[u8]) -> bool {
    let Some(end) = find(buf, b"\r\n\r\n") else { return false };
    let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
    if head.contains("transfer-encoding: chunked") {
        return find(&buf[end..], b"\r\n0\r\n").is_some() && buf.ends_with(b"\r\n\r\n");
    }
    true
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

#[test]
fn request_trailers_are_not_passed_on() {
    rt::block_on(async {
        let (be, got) = raw_backend(b"HTTP/1.1 200 OK\r\nContent-length: 2\r\n\r\nok");
        let yaml = format!("sites:\n  a.test:\n    to: [\"{be}\"]\n");
        let p = proxy(&yaml, HttpOptions::default());
        let r = client(move || {
            one(p, b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-Trail: secret\r\n\r\n").unwrap()
        })
        .await;
        assert_eq!(r.status, 200);
        let raw = got.lock().unwrap().clone();
        let text = String::from_utf8_lossy(&raw).into_owned();
        assert!(!text.contains("X-Trail"), "the trailer reached the backend: {text}");
        assert!(text.ends_with("3\r\nabc\r\n0\r\n\r\n"), "{text}");
    });
}

#[test]
fn response_trailers_are_not_passed_on() {
    rt::block_on(async {
        let (be, _got) = raw_backend(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-Trail: secret\r\n\r\n",
        );
        let yaml = format!("sites:\n  a.test:\n    to: [\"{be}\"]\n");
        let p = proxy(&yaml, HttpOptions::default());
        let raw = client(move || {
            let mut s = connect(p);
            s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            let mut out = Vec::new();
            let mut chunk = [0u8; 1024];
            let deadline = Instant::now() + Duration::from_secs(5);
            while !out.ends_with(b"0\r\n\r\n") && Instant::now() < deadline {
                match s.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => out.extend_from_slice(&chunk[..n]),
                }
            }
            out
        })
        .await;
        let text = String::from_utf8_lossy(&raw).into_owned();
        assert!(!text.contains("X-Trail"), "the trailer reached the client: {text}");
        assert!(text.ends_with("3\r\nabc\r\n0\r\n\r\n"), "{text}");
    });
}

#[test]
fn option_forwarded_writes_the_rfc7239_parameters_chosen() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let yaml = format!(
            "sites:\n  a.test:\n    to: [\"{}\"]\n    options:\n      forwarded: [for, by, proto, host]\n",
            b.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        let seen = b.seen.borrow();
        assert_eq!(seen[0].header("forwarded").as_deref(), Some("proto=http;host=\"a.test\";by=127.0.0.1;for=127.0.0.1"));
    });
}

#[test]
fn option_forwarded_without_parameters_is_for_and_proto() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let yaml = format!("sites:\n  a.test:\n    to: [\"{}\"]\n    options:\n      forwarded: true\n", b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\nForwarded: for=6.6.6.6\r\n\r\n").unwrap()).await;
        let seen = b.seen.borrow();
        assert_eq!(seen[0].header("forwarded").as_deref(), Some("proto=http;for=127.0.0.1"));
    });
}

#[test]
fn an_h2c_upgrade_never_reaches_the_server() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let yaml = format!("sites:\n  a.test:\n    to: [\"{}\"]\n", b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        let r = client(move || {
            one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA\r\n\r\n").unwrap()
        })
        .await;
        assert_eq!(r.status, 200);
        let seen = b.seen.borrow();
        assert_eq!(seen[0].header("upgrade"), None, "{}", seen[0].head);
        assert_eq!(seen[0].header("http2-settings"), None);
    });
}


#[test]
fn timeout_tunnel_closes_an_idle_upgraded_connection() {
    // A backend that switches protocols and then says nothing more.
    let l = StdListener::bind("127.0.0.1:0").unwrap();
    let be = l.local_addr().unwrap();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = l.accept() {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
            s.set_read_timeout(Some(Duration::from_secs(10))).ok();
            let _ = s.read(&mut buf); // until the proxy closes its side
        }
    });
    let yaml = format!("sites:\n  a.test:\n    to: [\"{be}\"]\n    timeouts:\n      tunnel: 300ms\n");
    rt::block_on(async {
        let p = proxy(&yaml, HttpOptions::default());
        let (closed_after, head) = client(move || {
            let mut s = connect(p);
            s.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
            s.write_all(b"GET /ws HTTP/1.1\r\nHost: a.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n").unwrap();
            let started = Instant::now();
            let mut out = Vec::new();
            let mut buf = [0u8; 256];
            let deadline = started + Duration::from_secs(5);
            loop {
                match s.read(&mut buf) {
                    Ok(0) => break (started.elapsed(), out),
                    Ok(n) => out.extend_from_slice(&buf[..n]),
                    Err(_) if Instant::now() < deadline => continue,
                    Err(_) => break (started.elapsed(), out),
                }
            }
        })
        .await;
        assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101"));
        assert!(closed_after >= Duration::from_millis(250), "closed before the tunnel timeout: {closed_after:?}");
        assert!(closed_after < Duration::from_secs(5), "the idle tunnel was not closed: {closed_after:?}");
    });
}

#[test]
fn a_trusted_proxy_names_the_client_for_limits_and_the_server() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let yaml = format!(
            "trusted_proxies: [127.0.0.0/8]\nsites:\n  a.test:\n    to: [\"{}\"]\n    rate_limit: 1/h per ip\n    http_request:\n      - \"set-header X-Src %[src]\"\n",
            b.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        let get = move |client: &str| {
            let req = format!(
                "GET / HTTP/1.1\r\nHost: a.test\r\nX-Forwarded-For: 6.6.6.6, {client}\r\nX-Forwarded-Proto: https\r\nX-Forwarded-Host: www.test\r\n\r\n"
            );
            one(p, req.as_bytes()).unwrap().status
        };
        let statuses = client(move || [get("203.0.113.5"), get("203.0.113.6"), get("203.0.113.5")]).await;
        assert_eq!(statuses, [200, 200, 429], "each client has its own budget");
        let seen = b.seen.borrow();
        assert_eq!(seen[0].header("x-src").as_deref(), Some("203.0.113.5"));
        assert_eq!(seen[0].header("x-forwarded-for").as_deref(), Some("203.0.113.5, 127.0.0.1"), "the spoofed hop is gone");
        assert_eq!(seen[0].header("x-forwarded-proto").as_deref(), Some("https"));
        assert_eq!(seen[0].header("x-forwarded-host").as_deref(), Some("www.test"));
    });
}
