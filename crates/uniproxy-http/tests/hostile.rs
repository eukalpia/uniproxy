//! Clients and servers that stall, stop reading, or close at a bad moment. The proxy must
//! neither hold resources for them without limit nor hand their failure to anyone else.

use crate::support;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener as StdListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use support::h2c::Client;
use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

/// How long a stalled peer may hold a connection in these tests (`timeouts.idle`).
const IDLE: &str = "timeouts: { idle: 1s }";

/// A server that answers its first connection with an endless body and reports when the proxy
/// gives that connection up.
fn endless_server() -> (SocketAddr, mpsc::Receiver<Duration>) {
    let l = StdListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut b = [0u8; 4096];
        let _ = s.read(&mut b);
        let t = Instant::now();
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 1000000000000\r\n\r\n");
        let chunk = vec![b'x'; 64 * 1024];
        while s.write_all(&chunk).is_ok() {}
        let _ = tx.send(t.elapsed());
    });
    (addr, rx)
}

/// Waits for `rx` without blocking the runtime.
async fn wait<T>(rx: &mpsc::Receiver<T>, limit: Duration) -> Option<T> {
    let t = Instant::now();
    while t.elapsed() < limit {
        if let Ok(v) = rx.try_recv() {
            return Some(v);
        }
        rt::sleep(Duration::from_millis(10)).await;
    }
    None
}

#[test]
fn an_http1_client_that_stops_reading_releases_the_server() {
    rt::block_on(async {
        let (addr, gone) = endless_server();
        let p = proxy(&format!("sites:\n  a.test:\n    to: [\"{addr}\"]\n    {IDLE}\n"), HttpOptions::default());
        let mut c = connect(p);
        c.write_all(b"GET /big HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
        assert!(wait(&gone, Duration::from_secs(8)).await.is_some(), "the server connection is still held");
        drop(c);
    });
}

#[test]
fn an_http2_client_that_grants_no_window_releases_the_server() {
    rt::block_on(async {
        let (addr, gone) = endless_server();
        let p = proxy(&format!("sites:\n  a.test:\n    to: [\"{addr}\"]\n    {IDLE}\n"), HttpOptions::default());
        let c = client(move || {
            let mut c = Client::connect(p);
            c.send("GET", "a.test", "/big", &[], None);
            c
        })
        .await;
        assert!(wait(&gone, Duration::from_secs(8)).await.is_some(), "the server connection is still held");
        drop(c);
    });
}

/// A server that reads the head of the request and then nothing more.
fn deaf_server() -> SocketAddr {
    let l = StdListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        while let Ok((mut s, _)) = l.accept() {
            let mut b = [0u8; 256];
            let _ = s.read(&mut b);
            held.push(s);
        }
    });
    addr
}

#[test]
fn a_server_that_stops_reading_the_body_gives_504() {
    rt::block_on(async {
        let addr = deaf_server();
        let p = proxy(&format!("sites:\n  a.test:\n    to: [\"{addr}\"]\n    {IDLE}\n"), HttpOptions::default());
        const N: usize = 20_000_000;
        let status = client(move || {
            let mut c = connect(p);
            c.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
            let mut w = c.try_clone().unwrap();
            std::thread::spawn(move || {
                let _ = w.write_all(format!("POST /up HTTP/1.1\r\nHost: a.test\r\nContent-Length: {N}\r\n\r\n").as_bytes());
                let _ = w.write_all(&vec![b'z'; N]);
            });
            read_resp(&mut c, &mut Vec::new(), false).map(|r| r.status)
        })
        .await;
        assert_eq!(status, Some(504));
    });
}

#[test]
fn an_http2_request_survives_an_idle_server_connection_that_was_closed() {
    rt::block_on(async {
        // Answers one request per connection, then closes it without having announced that.
        let l = StdListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            while let Ok((mut s, _)) = l.accept() {
                std::thread::spawn(move || {
                    let mut b = [0u8; 4096];
                    if s.read(&mut b).unwrap_or(0) > 0 {
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
                        // Closes on the next request, not before: the proxy cannot notice.
                        let _ = s.read(&mut b);
                    }
                });
            }
        });
        let p = proxy(&format!("sites:\n{}", site("a.test", addr)), HttpOptions::default());
        let statuses = client(move || {
            let mut c = Client::connect(p);
            (0..4)
                .map(|_| {
                    let s = c.send("GET", "a.test", "/", &[], None);
                    c.read(s).status
                })
                .collect::<Vec<_>>()
        })
        .await;
        assert_eq!(statuses, [200, 200, 200, 200]);
    });
}

#[test]
fn a_cached_answer_larger_than_the_http2_window_arrives_whole() {
    rt::block_on(async {
        const LEN: usize = 300_000;
        let b = backend(|_| {
            let mut r = format!("HTTP/1.1 200 OK\r\ncache-control: max-age=60\r\ncontent-length: {LEN}\r\n\r\n").into_bytes();
            r.extend((0..LEN).map(|i| b'a' + (i % 26) as u8));
            r
        });
        let p = proxy(
            &format!("sites:\n  a.test:\n    to: [\"{}\"]\n    cache: {{ size: 4m, max_object: 1m }}\n", b.addr),
            HttpOptions::default(),
        );
        let (miss, hit) = client(move || {
            let mut c = Client::connect(p);
            let s = c.send("GET", "a.test", "/x", &[], None);
            let miss = c.read(s);
            let s = c.send("GET", "a.test", "/x", &[], None);
            (miss, c.read(s))
        })
        .await;
        assert_eq!(miss.body.len(), LEN);
        assert!(hit.header("age").is_some(), "from the cache: {:?}", hit.headers);
        assert_eq!(hit.body.len(), LEN);
        assert!(hit.body == miss.body, "the same bytes");
        for name in ["content-length", "age"] {
            assert_eq!(hit.headers.iter().filter(|(n, _)| n == name).count(), 1, "one {name}: {:?}", hit.headers);
        }
    });
}

#[test]
fn head_gets_no_body_from_the_proxy_itself() {
    rt::block_on(async {
        let b = backend(|_| ok("from the server"));
        let cfg = format!(
            "sites:\n  a.test:\n    to: [\"{}\"]\n    http_request:\n      - \"return status 200 content-type text/plain string hello if {{ path /own }}\"\n      - \"deny deny_status 403 if {{ path /deny }}\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let raw = client(move || {
            // Pipelined: a body after the first head would be read as the start of the next answer.
            let mut c = connect(p);
            c.write_all(
                b"HEAD /own HTTP/1.1\r\nHost: a.test\r\n\r\nHEAD /deny HTTP/1.1\r\nHost: a.test\r\n\r\nGET /last HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
            let mut out = Vec::new();
            let _ = c.read_to_end(&mut out);
            String::from_utf8_lossy(&out).into_owned()
        })
        .await;
        let heads: Vec<&str> = raw.split("HTTP/1.1 ").skip(1).collect();
        assert_eq!(heads.len(), 3, "{raw}");
        assert!(heads[0].starts_with("200") && heads[0].contains("content-length: 5\r\n") && heads[0].ends_with("\r\n\r\n"), "{raw}");
        assert!(heads[1].starts_with("403") && heads[1].ends_with("\r\n\r\n"), "{raw}");
        assert!(heads[2].ends_with("from the server"), "{raw}");

        let h2 = client(move || {
            let mut c = Client::connect(p);
            let s = c.send("HEAD", "a.test", "/own", &[], None);
            c.read(s)
        })
        .await;
        assert_eq!((h2.status, h2.body.len()), (200, 0));
        assert_eq!(h2.header("content-length"), Some("5"));
    });
}

#[test]
fn an_http2_client_that_leaves_with_output_pending_costs_no_cpu() {
    rt::block_on(async {
        let (addr, _gone) = endless_server();
        let p = proxy(&format!("sites:\n{}", site("a.test", addr)), HttpOptions::default());
        // Large windows, nothing read, then a half-close: our output cannot be flushed.
        let c = client(move || {
            let mut c = Client::connect(p);
            let mut out = Vec::new();
            uniproxy_h2::frame::encode_window_update(&mut out, 0, 1 << 30).unwrap();
            c.s.write_all(&out).unwrap();
            let s = c.send("GET", "a.test", "/big", &[], None);
            let mut out = Vec::new();
            uniproxy_h2::frame::encode_window_update(&mut out, s, 1 << 30).unwrap();
            c.s.write_all(&out).unwrap();
            std::thread::sleep(Duration::from_millis(300));
            c.s.shutdown(std::net::Shutdown::Write).unwrap();
            c
        })
        .await;
        let cpu = thread_cpu();
        rt::sleep(Duration::from_millis(500)).await;
        let used = thread_cpu() - cpu;
        assert!(used < Duration::from_millis(100), "the event loop burned {used:?} of 500ms");
        drop(c);
    });
}

/// Requests that cannot be repeated share a server connection too, but never one that the
/// server has already closed.
#[test]
fn posts_reuse_a_live_server_connection_and_avoid_a_closed_one() {
    rt::block_on(async {
        let b = backend(|s| ok(&s.body.len().to_string()));
        let p = proxy(&format!("sites:\n{}", site("a.test", b.addr)), HttpOptions::default());
        let post = |c: &mut std::net::TcpStream| {
            c.write_all(b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 3\r\n\r\nabc").unwrap();
            read_resp(c, &mut Vec::new(), false).unwrap().status
        };
        let statuses = client(move || {
            let mut c = connect(p);
            [post(&mut c), post(&mut c), post(&mut c)]
        })
        .await;
        assert_eq!(statuses, [200, 200, 200]);
        assert_eq!(b.connections.get(), 1, "one client connection, one server connection");
        // A new client's first POST does not gamble on a kept connection.
        let status = client(move || post(&mut connect(p))).await;
        assert_eq!((status, b.connections.get()), (200, 2));

        // This server closes 20 ms after each answer, without announcing it to anybody but this test.
        let l = StdListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let (closed, is_closed) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            while let Ok((mut s, _)) = l.accept() {
                let closed = closed.clone();
                std::thread::spawn(move || {
                    let mut b = [0u8; 4096];
                    if s.read(&mut b).unwrap_or(0) > 0 {
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
                        std::thread::sleep(Duration::from_millis(20));
                        drop(s);
                        let _ = closed.send(());
                    }
                });
            }
        });
        let p = proxy(&format!("sites:\n{}", site("a.test", addr)), HttpOptions::default());
        let statuses = client(move || {
            let mut c = connect(p);
            (0..4)
                .map(|_| {
                    let s = post(&mut c);
                    is_closed.recv_timeout(Duration::from_secs(10)).expect("the server closes");
                    std::thread::sleep(Duration::from_millis(50));
                    s
                })
                .collect::<Vec<_>>()
        })
        .await;
        assert_eq!(statuses, [200, 200, 200, 200]);
    });
}

/// One upload goes to a server that takes nothing. It stops within its own window; the other
/// streams of the connection do not notice.
#[test]
fn a_stuck_http2_upload_does_not_hold_up_the_other_streams() {
    rt::block_on(async {
        let deaf = deaf_server();
        let b = backend(|s| ok(&s.body.len().to_string()));
        let p = proxy(
            &format!("sites:\n  deaf.test:\n    to: [\"{deaf}\"]\n{}", site("a.test", b.addr)),
            HttpOptions::default(),
        );
        let (stuck, others, took) = client(move || {
            let mut c = Client::connect(p);
            // Uploads until the window stays shut: the socket buffers on the way to the deaf
            // server swallow the first megabytes.
            let stuck = c.head("POST", "deaf.test", "/", &[], false);
            let (mut shut, t) = (0, Instant::now());
            while shut < 20 && t.elapsed() < Duration::from_secs(20) {
                let n = c.writable(stuck).min(16_000);
                c.data(stuck, &vec![b'x'; n], false);
                shut = if n == 0 { shut + 1 } else { 0 };
                if n == 0 {
                    // Another request makes the client read what the server has sent.
                    std::thread::sleep(Duration::from_millis(5));
                    let s = c.send("GET", "a.test", "/ping", &[], None);
                    assert_eq!(c.read(s).status, 200);
                }
            }
            let t = Instant::now();
            let others: Vec<u16> = (0..5)
                .map(|_| {
                    let s = c.send("POST", "a.test", "/", &[], Some(&vec![b'y'; 300_000]));
                    let r = c.read(s);
                    assert_eq!(r.body, b"300000");
                    r.status
                })
                .collect();
            (c.writable(stuck) == 0, others, t.elapsed())
        })
        .await;
        assert!(stuck, "the upload to the deaf server has stopped at its window");
        assert_eq!(others, [200; 5]);
        assert!(took < Duration::from_secs(3), "the others took {took:?}");
    });
}

#[test]
fn an_http2_body_without_a_length_is_counted_against_max_body() {
    rt::block_on(async {
        let b = backend(|s| ok(&s.body.len().to_string()));
        let p = proxy(&format!("limits: {{ max_body: 100k }}\nsites:\n{}", site("a.test", b.addr)), HttpOptions::default());
        let (small, big) = client(move || {
            let mut c = Client::connect(p);
            let s = c.send("POST", "a.test", "/", &[], Some(&vec![b'x'; 50_000]));
            let small = c.read(s);
            let s = c.send("POST", "a.test", "/", &[], Some(&vec![b'x'; 150_000]));
            (small, c.read(s))
        })
        .await;
        assert_eq!((small.status, small.body.as_slice()), (200, &b"50000"[..]));
        assert_eq!(big.status, 413);
        assert!(b.seen.borrow().iter().all(|s| s.body.len() < 150_000), "the server never gets the big one whole");
    });
}

/// CPU time of this thread.
fn thread_cpu() -> Duration {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is a valid timespec to write to.
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
    Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
}

/// The windows are the client's choice: they must not decide how much of a response we keep in
/// memory for a client that does not read.
#[test]
fn a_huge_http2_window_does_not_pull_the_response_into_memory() {
    rt::block_on(async {
        let sent = Arc::new(AtomicUsize::new(0));
        let l = StdListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let count = sent.clone();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let _ = s.read(&mut [0u8; 4096]);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 1000000000000\r\n\r\n");
            let chunk = vec![b'x'; 64 * 1024];
            while s.write_all(&chunk).is_ok() {
                count.fetch_add(chunk.len(), Ordering::Relaxed);
            }
        });
        let p = proxy(&format!("sites:\n{}", site("a.test", addr)), HttpOptions::default());
        let c = client(move || {
            let mut c = Client::connect(p);
            c.grant_everything();
            c.send("GET", "a.test", "/big", &[], None);
            c
        })
        .await;
        // The socket buffers on the way fill up, and then nothing moves.
        let (mut before, started) = (usize::MAX, Instant::now());
        while sent.load(Ordering::Relaxed) != before || before == 0 {
            before = sent.load(Ordering::Relaxed);
            assert!(before < 32 << 20 && started.elapsed() < Duration::from_secs(10), "{before} bytes and counting");
            rt::sleep(Duration::from_millis(200)).await;
        }
        drop(c);
    });
}

/// One empty line before a request is allowed (RFC 9112, 2.2), and it is not a part of the request.
#[test]
fn an_empty_line_before_head_brings_no_body() {
    rt::block_on(async {
        let p = proxy("sites:\n  a.test:\n    tls: off\n    routes:\n      - http_request: [\"return status 200 content-type text/plain string surprise\"]\n        to: 127.0.0.1:9\n", HttpOptions::default());
        client(move || {
            let (mut s, mut pending) = (connect(p), Vec::new());
            s.write_all(b"\r\nHEAD / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            let first = read_resp(&mut s, &mut pending, true).expect("an answer");
            assert_eq!((first.status, first.header("content-length").as_deref()), (200, Some("8")));
            s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            let second = read_resp(&mut s, &mut pending, false).expect("the next answer begins where the head of the first has ended");
            assert_eq!((second.status, &second.body[..]), (200, &b"surprise"[..]));
        })
        .await;
    });
}

#[test]
fn an_empty_line_before_a_request_does_not_hide_it_from_the_log() {
    let lines = log_lines("%HM %HP", "    to: 127.0.0.1:9\n    health: off\n", 1, |p| {
        assert!(one(p, b"\r\nGET /secret HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").is_some());
    });
    assert!(lines[0].contains("GET /secret"), "{lines:?}");
}
