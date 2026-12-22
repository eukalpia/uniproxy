//! Options of item 5: `http-buffer-request`, `http-ignore-probes`, trailer dropping,
//! `option forwarded`, `disable-h2-upgrade`, `log-separate-errors` / `error-log-format`, and
//! `timeout tunnel`. Waits on the wire and in the log are deadlines, never fixed sleeps.

mod support;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener as StdListener, TcpStream as StdStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use support::*;
use uniproxy_http::{HttpOptions, HttpService, Worker};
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

/// Lines of an access log, read while the logger runs: waits (up to 5 s) for `expect` lines,
/// then a short quiet window for any extra line.
fn logged_lines(path: &std::path::Path, expect: usize) -> Vec<String> {
    let started = Instant::now();
    let mut lines = read_lines(path);
    while lines.len() < expect && started.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(10));
        lines = read_lines(path);
    }
    std::thread::sleep(Duration::from_millis(150));
    read_lines(path)
}

fn read_lines(path: &std::path::Path) -> Vec<String> {
    std::fs::read_to_string(path).unwrap_or_default().lines().map(str::to_string).collect()
}

fn run_with_log(yaml: String, expect: usize, drive: impl FnOnce(SocketAddr) + Send + 'static) -> Vec<String> {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("options-more-{}-{}.log", std::process::id(), expect));
    let _ = std::fs::remove_file(&path);
    let logger = uniproxy_log::Logger::start(uniproxy_log::Sink::File(path.clone()), uniproxy_log::LogOptions::default());
    let handle = logger.handle();
    rt::block_on(async {
        let cfg = uniproxy_config::from_yaml(&yaml, "t.yaml").unwrap_or_else(|e| panic!("{e:?}"));
        let svc = HttpService::build(&cfg, HttpOptions::default(), |a| match a {
            uniproxy_config::model::Address::Ip(sa) => Ok(*sa),
            o => Err(format!("{o:?}")),
        })
        .unwrap_or_else(|e| panic!("{e}"));
        let l = uniproxy_rt::TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let p = l.local_addr().unwrap();
        let w = std::rc::Rc::new(Worker::new(std::sync::Arc::new(svc), 0, Some(handle)));
        rt::spawn(uniproxy_http::serve_http(uniproxy_rt::LocalAccept::Own(l), w));
        client(move || drive(p)).await;
    });
    let lines = logged_lines(&path, expect);
    drop(logger);
    let _ = std::fs::remove_file(&path);
    lines
}

#[test]
#[ignore = "the option is not implemented yet"]
fn buffer_request_refuses_a_body_over_the_buffer_and_passes_a_small_one() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let yaml = format!(
            "sites:\n  a.test:\n    to: [\"{}\"]\n    options:\n      http_buffer_request: true\n",
            b.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        let big = vec![b'a'; 20_000];
        let small = b"0123456789".to_vec();
        let (r_big, r_small) = client(move || {
            let mut req_big = format!("POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: {}\r\n\r\n", big.len()).into_bytes();
            req_big.extend_from_slice(&big);
            let mut req_small = format!("POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: {}\r\n\r\n", small.len()).into_bytes();
            req_small.extend_from_slice(&small);
            (one(p, &req_big).unwrap(), one(p, &req_small).unwrap())
        })
        .await;
        assert_eq!(r_big.status, 413, "the 16 KiB buffer must refuse a larger body");
        assert_eq!(r_small.status, 200);
        let seen = b.seen.borrow();
        assert_eq!(seen.len(), 1, "only the small request reaches the backend");
        assert_eq!(seen[0].body, b"0123456789");
    });
}

#[test]
#[ignore = "the option is not implemented yet"]
fn probes_are_logged_only_when_ignore_probes_is_off() {
    let probe = |p: SocketAddr| {
        let s = StdStream::connect(p).unwrap();
        drop(s);
    };
    let on = run_with_log(
        "log:\n  format: \"%ST\"\nsites:\n  a.test:\n    to: [\"10.0.0.1:80\"]\n".to_string(),
        0,
        probe,
    );
    assert!(on.is_empty(), "a probe is ignored by default: {on:?}");
    let off = run_with_log(
        "log:\n  format: \"%ST\"\n  ignore_probes: false\nsites:\n  a.test:\n    to: [\"10.0.0.1:80\"]\n".to_string(),
        1,
        probe,
    );
    assert_eq!(off.len(), 1, "with ignore_probes off the probe is logged: {off:?}");
}

#[test]
#[ignore = "the option is not implemented yet"]
fn drop_request_trailers_removes_them_from_the_chunked_body() {
    rt::block_on(async {
        let (be, got) = raw_backend(b"HTTP/1.1 200 OK\r\nContent-length: 2\r\n\r\nok");
        let yaml = format!("sites:\n  a.test:\n    to: [\"{be}\"]\n    options:\n      drop_request_trailers: true\n");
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
#[ignore = "the option is not implemented yet"]
fn drop_response_trailers_removes_them_from_the_chunked_answer() {
    rt::block_on(async {
        let (be, _got) = raw_backend(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-Trail: secret\r\n\r\n",
        );
        let yaml = format!("sites:\n  a.test:\n    to: [\"{be}\"]\n    options:\n      drop_response_trailers: true\n");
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
#[ignore = "the option is not implemented yet"]
fn option_forwarded_writes_the_rfc7239_parameters_chosen() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let yaml = format!(
            "sites:\n  a.test:\n    to: [\"{}\"]\n    options:\n      forwarded:\n        for: true\n        by: true\n        proto: true\n        host: true\n",
            b.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        let seen = b.seen.borrow();
        assert_eq!(seen[0].header("forwarded").as_deref(), Some("for=127.0.0.1;by=127.0.0.1;proto=http;host=a.test"));
    });
}

#[test]
#[ignore = "the option is not implemented yet"]
fn option_forwarded_without_parameters_is_for_and_proto() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let yaml = format!("sites:\n  a.test:\n    to: [\"{}\"]\n    options:\n      forwarded: true\n", b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        let seen = b.seen.borrow();
        assert_eq!(seen[0].header("forwarded").as_deref(), Some("for=127.0.0.1;proto=http"));
    });
}

#[test]
#[ignore = "the option is not implemented yet"]
fn disable_h2_upgrade_keeps_an_h2c_upgrade_away_from_the_backend() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let yaml = format!("sites:\n  a.test:\n    to: [\"{}\"]\n    options:\n      disable_h2_upgrade: true\n", b.addr);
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
#[ignore = "the option is not implemented yet"]
fn log_separate_errors_writes_error_answers_in_the_error_format_only() {
    let yaml = |be: SocketAddr| {
        format!(
            "log:\n  format: \"%ST\"\nsites:\n  a.test:\n    to: [\"{be}\"]\n    options:\n      log_separate_errors: true\n      error_log_format: \"ERR %ST\"\n"
        )
    };
    let b = backend(|s| {
        if s.head.starts_with("GET /boom") {
            b"HTTP/1.1 500 Internal Server Error\r\ncontent-length: 0\r\n\r\n".to_vec()
        } else {
            ok("x")
        }
    });
    let be = b.addr;
    let lines = run_with_log(yaml(be), 2, move |p| {
        one(p, b"GET /boom HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
        one(p, b"GET /fine HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
    });
    assert_eq!(lines, vec!["ERR 500".to_string(), "200".to_string()], "{lines:?}");
}

#[test]
#[ignore = "the option is not implemented yet"]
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
