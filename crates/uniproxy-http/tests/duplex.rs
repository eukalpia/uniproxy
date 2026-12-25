//! Request bodies that are still on their way when the answer comes, and bodies that nobody
//! asked for.

use crate::support;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener as StdListener, TcpStream as StdStream};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use support::h2c::Client;
use support::*;
use uniproxy_h1::{ChunkedDecoder, Limits};
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

const OK_CHUNKED: &[u8] = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n";

/// A server that handles each connection with `f` on a thread of its own.
fn server(f: impl Fn(StdStream) + Send + Sync + Copy + 'static) -> SocketAddr {
    let l = StdListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        while let Ok((s, _)) = l.accept() {
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            std::thread::spawn(move || f(s));
        }
    });
    addr
}

/// Reads a request head; returns it and what came with it.
fn head_of(s: &mut StdStream) -> Option<(String, Vec<u8>)> {
    let (mut got, mut b) = (Vec::new(), [0u8; 4096]);
    loop {
        if let Some(i) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = got.split_off(i + 4);
            return Some((String::from_utf8(got).unwrap().to_lowercase(), rest));
        }
        match s.read(&mut b) {
            Ok(n) if n > 0 => got.extend_from_slice(&b[..n]),
            _ => return None,
        }
    }
}

/// Sends every body byte back as soon as it is read, and reads no further before that: with a
/// proxy that waits for the end of the upload, both would wait forever.
fn echo(mut s: StdStream) {
    while let Some((head, mut data)) = head_of(&mut s) {
        let mut left = head.lines().find_map(|l| l.strip_prefix("content-length: ")).map(|v| v.parse::<usize>().unwrap());
        let mut dec = ChunkedDecoder::new(Limits::default());
        s.write_all(OK_CHUNKED).unwrap();
        loop {
            let (mut body, mut done) = (Vec::new(), left == Some(0));
            if let Some(n) = &mut left {
                body = std::mem::take(&mut data);
                *n -= body.len();
                done = *n == 0;
            } else {
                while !data.is_empty() && !done {
                    let d = dec.decode(&data).unwrap();
                    if let Some(r) = d.data.clone() {
                        body.extend_from_slice(&data[r]);
                    }
                    data.drain(..d.consumed);
                    done = d.done;
                    if d.consumed == 0 {
                        break;
                    }
                }
            }
            let framed = match body.len() {
                0 => Vec::new(),
                n => [format!("{n:x}\r\n").as_bytes(), &body, b"\r\n"].concat(),
            };
            if s.write_all(&framed).is_err() {
                return;
            }
            if done {
                let _ = s.write_all(b"0\r\n\r\n");
                break;
            }
            let mut b = vec![0u8; 64 * 1024];
            match s.read(&mut b) {
                Ok(n) if n > 0 => data.extend_from_slice(&b[..n]),
                _ => return,
            }
        }
    }
}

/// 24 MB: more than any socket buffers on the way hold.
const BIG: usize = 24_000_000;

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i / 251 % 256) as u8 ^ (i % 256) as u8).collect()
}

#[test]
fn an_echo_flows_both_ways_at_once_over_http1() {
    rt::block_on(async {
        let p = proxy(&format!("sites:\n{}", site("a.test", server(echo))), HttpOptions::default());
        let same = client(move || {
            let body = pattern(BIG);
            let mut same = Vec::new();
            let mut s = connect(p);
            for chunked in [false, true, false] {
                // All on one connection: it stays usable.
                let mut w = s.try_clone().unwrap();
                let sent = body.clone();
                let up = std::thread::spawn(move || {
                    let framing = if chunked { "Transfer-Encoding: chunked".into() } else { format!("Content-Length: {BIG}") };
                    w.write_all(format!("POST / HTTP/1.1\r\nHost: a.test\r\n{framing}\r\n\r\n").as_bytes()).unwrap();
                    if !chunked {
                        return w.write_all(&sent).unwrap();
                    }
                    for c in sent.chunks(50_000) {
                        w.write_all(&[format!("{:x}\r\n", c.len()).as_bytes(), c, b"\r\n"].concat()).unwrap();
                    }
                    w.write_all(b"0\r\n\r\n").unwrap();
                });
                let r = read_resp(&mut s, &mut Vec::new(), false).unwrap();
                up.join().unwrap();
                same.push(r.status == 200 && r.body == body);
            }
            same
        })
        .await;
        assert_eq!(same, [true; 3]);
    });
}

#[test]
fn an_echo_flows_both_ways_at_once_over_http2() {
    rt::block_on(async {
        let p = proxy(&format!("sites:\n{}", site("a.test", server(echo))), HttpOptions::default());
        let ok = client(move || {
            let body = pattern(BIG / 4);
            let mut c = Client::connect(p);
            // A conversation: each side waits for the other's last word.
            let s = c.head("POST", "a.test", "/", &[], false);
            c.data(s, b"ping", false);
            let first = c.read_part(s, 4);
            c.data(s, b"pong", true);
            let all = c.read(s).body;
            let s = c.send("POST", "a.test", "/", &[], Some(&body));
            (first == b"ping", all == b"pingpong", c.read(s).body == body)
        })
        .await;
        assert_eq!(ok, (true, true, true));
    });
}

/// The clock of `timeouts.idle` is shared: a client that listens is not a silent one.
#[test]
fn a_long_answer_outlives_the_idle_time_of_an_open_request() {
    rt::block_on(async {
        let addr = server(|mut s| {
            head_of(&mut s);
            s.write_all(OK_CHUNKED).unwrap();
            for _ in 0..8 {
                std::thread::sleep(Duration::from_millis(200));
                s.write_all(b"1\r\nx\r\n").unwrap();
            }
            s.write_all(b"0\r\n\r\n").unwrap();
            let _ = s.read(&mut [0u8; 64]);
        });
        let yaml = format!("sites:\n  a.test:\n    to: [\"{addr}\"]\n    timeouts: {{ idle: 700ms }}\n");
        let p = proxy(&yaml, HttpOptions::default());
        let (body, reset) = client(move || {
            let mut c = Client::connect(p);
            let s = c.head("POST", "a.test", "/", &[], false);
            c.data(s, b"hello", false);
            let r = c.read(s);
            (r.body, r.reset)
        })
        .await;
        assert_eq!((body.as_slice(), reset), (&b"xxxxxxxx"[..], None));
    });
}

/// A server may answer first and read the rest of the body afterwards: it gets all of it, and
/// both connections serve the next request.
#[test]
fn an_early_answer_does_not_cut_the_upload() {
    rt::block_on(async {
        let (tx, rx) = mpsc::channel();
        let l = StdListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            for _ in 0..2 {
                let (_, rest) = head_of(&mut s).unwrap();
                s.write_all(b"HTTP/1.1 202 Accepted\r\ncontent-length: 0\r\n\r\n").unwrap();
                let mut left = 3_000_000 - rest.len();
                let mut b = [0u8; 8192];
                while left > 0 {
                    let most = left.min(b.len());
                    left -= s.read(&mut b[..most]).unwrap();
                }
                tx.send(()).unwrap();
            }
        });
        let p = proxy(&format!("sites:\n{}", site("a.test", addr)), HttpOptions::default());
        let statuses = client(move || {
            let mut s = connect(p);
            (0..2)
                .map(|_| {
                    s.write_all(b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 3000000\r\n\r\n").unwrap();
                    s.write_all(&vec![b'u'; 1_000_000]).unwrap();
                    let r = read_resp(&mut s, &mut Vec::new(), false).unwrap(); // before the rest is sent
                    s.write_all(&vec![b'u'; 2_000_000]).unwrap();
                    r.status
                })
                .collect::<Vec<_>>()
        })
        .await;
        assert_eq!(statuses, [202, 202]);
        assert!(rx.try_iter().count() >= 1, "the server has read a whole body");
    });
}

/// A body sent to a proxy that answers by itself is not the next request.
#[test]
fn a_body_nobody_asked_for_is_not_read_as_a_request() {
    rt::block_on(async {
        let b = backend(|s| ok(s.head.split_whitespace().nth(1).unwrap()));
        let yaml = format!(
            "sites:\n  a.test:\n    to: [\"{}\"]\n    http_request:\n      - \"redirect location /elsewhere if {{ path /moved }}\"\n      - \"deny deny_status 403 if {{ path /denied }}\"\n",
            b.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        let evil = "GET /smuggled HTTP/1.1\r\nHost: a.test\r\n\r\n";
        let next = "GET /next HTTP/1.1\r\nHost: a.test\r\n\r\n";
        let answers = client(move || {
            let framed = |path: &str, framing: &str, body: &str| {
                let mut s = connect(p);
                let mut got = Vec::new();
                let _ = s.write_all(format!("POST {path} HTTP/1.1\r\nHost: a.test\r\n{framing}\r\n\r\n{body}{next}").as_bytes());
                let mut pending = Vec::new();
                s.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
                while let Some(r) = read_resp(&mut s, &mut pending, false) {
                    got.push((r.status, String::from_utf8(r.body).unwrap()));
                }
                got.into_iter().map(|(status, body)| if status == 200 { body } else { status.to_string() }).collect::<Vec<_>>()
            };
            let length = format!("Content-Length: {}", evil.len());
            let chunks = format!("{:x}\r\n{evil}\r\n0\r\n\r\n", evil.len());
            let long = format!("{evil}{}", "x".repeat(200_000));
            [
                framed("/moved", &length, evil),
                framed("/denied", &length, evil),
                framed("/moved", "Transfer-Encoding: chunked", &chunks),
                // Too long to skip, malformed, or perhaps never sent: the connection ends.
                framed("/moved", &format!("Content-Length: {}", long.len()), &long),
                framed("/moved", "Transfer-Encoding: chunked", &format!("zz\r\n{evil}")),
            ]
        })
        .await;
        assert_eq!(answers[0], ["302", "/next"]);
        assert!(answers[1][0] == "403" && !answers[1].contains(&"/smuggled".to_string()), "{answers:?}");
        assert_eq!(answers[2], ["302", "/next"]);
        assert_eq!(answers[3], ["302"]);
        assert_eq!(answers[4], ["302"]);
        assert!(b.seen.borrow().iter().all(|s| !s.head.contains("smuggled")), "the server got the smuggled request");
    });
}

/// Closing a socket with unread data resets it, and the reset overtakes the response.
#[test]
fn a_refused_upload_still_shows_its_answer() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let p = proxy(&format!("limits: {{ max_body: 1k }}\nsites:\n{}", site("a.test", b.addr)), HttpOptions::default());
        let (statuses, took) = client(move || {
            let t = Instant::now();
            let statuses: Vec<_> = (0..5)
                .map(|_| {
                    let mut s = connect(p);
                    s.write_all(b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4000000\r\n\r\n").unwrap();
                    // A client that reads only after it has sent everything.
                    let sent = s.write_all(&vec![b'x'; 4_000_000]).is_ok();
                    (sent, read_resp(&mut s, &mut Vec::new(), false).map(|r| r.status))
                })
                .collect();
            (statuses, t.elapsed())
        })
        .await;
        assert_eq!(statuses, [(true, Some(413)); 5]);
        assert!(took < Duration::from_secs(4), "{took:?}");
    });
}

/// A request that its client resets is logged like any other.
#[test]
fn a_reset_http2_request_is_logged() {
    let path = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("access-rst-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let logger = uniproxy_log::Logger::try_start(uniproxy_log::Sink::File(path.clone()), uniproxy_log::LogOptions::default()).unwrap();
    let (handle, written) = (logger.handle(), path.clone());
    rt::block_on(async move {
        let addr = server(|mut s| {
            head_of(&mut s);
            std::thread::sleep(Duration::from_secs(5));
        });
        let yaml = format!("log: {{ format: httplog }}\nsites:\n{}", site("a.test", addr));
        let cfg = uniproxy_config::from_yaml(&yaml, "t.yaml").unwrap();
        let svc = uniproxy_http::HttpService::build(&cfg, HttpOptions::default(), |a| match a {
            uniproxy_config::model::Address::Ip(sa) => Ok(*sa),
            o => Err(format!("{o:?}")),
        })
        .unwrap();
        let l = rt::TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let p = l.local_addr().unwrap();
        let w = std::rc::Rc::new(uniproxy_http::Worker::new(std::sync::Arc::new(svc), 0, Some(vec![handle])));
        rt::spawn(uniproxy_http::serve_http(rt::LocalAccept::Own(l), w));
        client(move || {
            let mut c = Client::connect(p);
            let s = c.send("GET", "a.test", "/given-up", &[], None);
            std::thread::sleep(Duration::from_millis(100));
            c.reset(s);
            std::thread::sleep(Duration::from_millis(100));
        })
        .await;
        logged(&written, 1).await;
    });
    drop(logger);
    let text = std::fs::read_to_string(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(text.contains("/given-up") && text.contains(" CH-- "), "{text}");
}
