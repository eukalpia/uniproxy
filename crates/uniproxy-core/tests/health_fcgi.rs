//! An HTTP check of a FastCGI application against a fake responder that reads the FastCGI
//! request (the parameters, then the empty body) and writes a CGI answer: a 200 passes, a 503
//! fails, and the parameters are what the application would see.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener as StdListener};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use uniproxy_config::model::{FcgiCheck, HealthCheck, HttpRule, HttpTest, CheckKind, ExpectOpts};
use uniproxy_core::health::{Checks, CheckParams, run_checks};
use uniproxy_core::lb::{Algo, Pool};
use uniproxy_acl::cond::AclSet;
use uniproxy_rt as rt;

const PARAMS: u8 = 4;
const STDIN: u8 = 5;
const STDOUT: u8 = 6;
const END_REQUEST: u8 = 3;

fn record(kind: u8, id: u16, content: &[u8]) -> Vec<u8> {
    let mut r = vec![1, kind, (id >> 8) as u8, id as u8, (content.len() >> 8) as u8, content.len() as u8, 0, 0];
    r.extend_from_slice(content);
    r
}

/// The name-value pairs of a PARAMS record.
fn pairs(mut b: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let len = |b: &mut &[u8]| -> usize {
        let first = b[0];
        if first < 0x80 {
            *b = &b[1..];
            first as usize
        } else {
            let n = u32::from_be_bytes([first & 0x7f, b[1], b[2], b[3]]) as usize;
            *b = &b[4..];
            n
        }
    };
    while !b.is_empty() {
        let n = len(&mut b);
        let v = len(&mut b);
        let name = String::from_utf8_lossy(&b[..n]).into_owned();
        let value = String::from_utf8_lossy(&b[n..n + v]).into_owned();
        b = &b[n + v..];
        out.push((name, value));
    }
    out
}

/// A FastCGI responder: answers each request with `answer` (a CGI head and body) and reports the
/// parameters of the request.
fn responder(answer: &'static [u8]) -> (SocketAddr, Receiver<HashMap<String, String>>) {
    let l = StdListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for conn in l.incoming().flatten() {
            let mut s = conn;
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let mut params: Vec<u8> = Vec::new();
            loop {
                let mut h = [0u8; 8];
                if s.read_exact(&mut h).is_err() {
                    break;
                }
                let kind = h[1];
                let id = u16::from_be_bytes([h[2], h[3]]);
                let len = u16::from_be_bytes([h[4], h[5]]) as usize;
                let mut content = vec![0u8; len + h[6] as usize];
                if s.read_exact(&mut content).is_err() {
                    break;
                }
                content.truncate(len);
                match kind {
                    PARAMS => {
                        if len == 0 {
                            let map: HashMap<String, String> = pairs(&params).into_iter().collect();
                            let _ = tx.send(map);
                        } else {
                            params.extend_from_slice(&content);
                        }
                    }
                    STDIN if len == 0 => {
                        let mut out = record(STDOUT, id, answer);
                        out.extend(record(STDOUT, id, &[]));
                        out.extend(record(END_REQUEST, id, &[0, 0, 0, 0, 0, 0, 0, 0]));
                        let _ = s.write_all(&out);
                        break;
                    }
                    _ => {}
                }
            }
        }
    });
    (addr, rx)
}

fn check(path: &str, want: u16, fcgi: FcgiCheck) -> CheckParams {
    let h = HealthCheck {
        kind: CheckKind::Http,
        path: Some(path.into()),
        every: Duration::from_secs(3600),
        timeout: Duration::from_secs(1),
        rise: 1,
        fall: 1,
        expect: vec![HttpRule { negate: false, test: HttpTest::Status(vec![(want, want)]), comment: None, opts: ExpectOpts::default() }],
        fcgi: Some(fcgi),
        ..HealthCheck::default()
    };
    CheckParams::compile(&h, &AclSet::new()).unwrap()
}

async fn got(rx: &Receiver<HashMap<String, String>>) -> HashMap<String, String> {
    let t = Instant::now();
    loop {
        if let Ok(p) = rx.try_recv() {
            return p;
        }
        assert!(t.elapsed() < Duration::from_secs(5), "the responder got no request");
        rt::sleep(Duration::from_millis(5)).await;
    }
}

async fn settle(limit: Duration, cond: impl Fn() -> bool, what: &str) {
    let t = Instant::now();
    while !cond() {
        assert!(t.elapsed() < limit, "{what}");
        rt::sleep(Duration::from_millis(5)).await;
    }
}

fn fcgi_app() -> FcgiCheck {
    FcgiCheck { docroot: "/srv/app".into(), index: "index.php".into() }
}

#[test]
fn a_fastcgi_ping_that_answers_200_passes_and_sends_the_script_name() {
    rt::block_on(async {
        let (addr, rx) = responder(b"Status: 200 OK\r\nContent-Type: text/plain\r\n\r\npong");
        let pool = Pool::new(vec![(addr, 1, false)], Algo::RoundRobin);
        rt::spawn(run_checks(pool.clone(), Checks::alike(check("/ping", 200, fcgi_app()), 1)));
        let params = got(&rx).await;
        assert_eq!(params.get("REQUEST_METHOD").map(String::as_str), Some("GET"));
        assert_eq!(params.get("SCRIPT_NAME").map(String::as_str), Some("/ping"));
        assert_eq!(params.get("SCRIPT_FILENAME").map(String::as_str), Some("/srv/app/ping"));
        assert_eq!(params.get("REQUEST_URI").map(String::as_str), Some("/ping"));
        assert_eq!(params.get("HTTP_HOST").map(String::as_str), Some(addr.to_string().as_str()));
        let s = pool.servers()[0].clone();
        rt::sleep(Duration::from_millis(100)).await;
        assert!(s.is_up(), "a 200 from the application must pass");
    });
}

#[test]
fn a_fastcgi_ping_that_answers_503_takes_the_server_down() {
    rt::block_on(async {
        let (addr, rx) = responder(b"Status: 503 Service Unavailable\r\n\r\n");
        let pool = Pool::new(vec![(addr, 1, false)], Algo::RoundRobin);
        rt::spawn(run_checks(pool.clone(), Checks::alike(check("/ping", 200, fcgi_app()), 1)));
        let _ = got(&rx).await;
        let s = pool.servers()[0].clone();
        settle(Duration::from_secs(5), || !s.is_up(), "a 503 from the application must fail the check").await;
    });
}

#[test]
fn a_fastcgi_ping_with_excessive_stderr_fails_before_timeout() {
    const STDERR: u8 = 7;
    rt::block_on(async {
        let l = StdListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                // Stream 320 KiB of STDERR records, then a valid 200 STDOUT so without a wire cap
                // the check would pass instead of failing.
                let chunk = vec![b'e'; 32 * 1024];
                for _ in 0..10 {
                    if s.write_all(&record(STDERR, 1, &chunk)).is_err() {
                        return;
                    }
                }
                let mut out = record(STDOUT, 1, b"Status: 200 OK\r\n\r\npong");
                out.extend(record(STDOUT, 1, &[]));
                out.extend(record(END_REQUEST, 1, &[0; 8]));
                let _ = s.write_all(&out);
            }
        });
        let pool = Pool::new(vec![(addr, 1, false)], Algo::RoundRobin);
        rt::spawn(run_checks(pool.clone(), Checks::alike(check("/ping", 200, fcgi_app()), 1)));
        let s = pool.servers()[0].clone();
        settle(Duration::from_secs(5), || !s.is_up(), "excessive FastCGI stderr wire bytes must fail the check").await;
    });
}

#[test]
fn a_fastcgi_ping_with_a_24k_reply_passes_without_truncation() {
    rt::block_on(async {
        let mut body = b"Status: 200 OK\r\nContent-Type: text/plain\r\n\r\n".to_vec();
        body.extend(vec![b'p'; 24 * 1024]);
        let reply: &'static [u8] = Box::leak(body.into_boxed_slice());
        let (addr, rx) = responder(reply);
        let pool = Pool::new(vec![(addr, 1, false)], Algo::RoundRobin);
        rt::spawn(run_checks(pool.clone(), Checks::alike(check("/ping", 200, fcgi_app()), 1)));
        let _ = got(&rx).await;
        let s = pool.servers()[0].clone();
        rt::sleep(Duration::from_millis(100)).await;
        assert!(s.is_up(), "a 24 KiB FastCGI STDOUT response within the 64 KiB cap must pass cleanly");
    });
}

/// It ends the request with a protocol status of its own, whatever it has written before.
#[test]
fn a_fastcgi_application_that_refuses_the_request_fails_the_check() {
    for (status, passes) in [(0, true), (1, false), (2, false), (3, false)] {
        rt::block_on(async move {
            let l = StdListener::bind("127.0.0.1:0").unwrap();
            let addr = l.local_addr().unwrap();
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || {
                let (mut s, _) = l.accept().unwrap();
                let _ = s.read(&mut [0u8; 4096]);
                let mut out = record(STDOUT, 1, b"Status: 200 OK\r\n\r\npong");
                out.extend(record(END_REQUEST, 1, &[0, 0, 0, 0, status, 0, 0, 0]));
                let _ = s.write_all(&out);
                let _ = tx.send(HashMap::new());
            });
            let pool = Pool::new(vec![(addr, 1, false)], Algo::RoundRobin);
            rt::spawn(run_checks(pool.clone(), Checks::alike(check("/ping", 200, fcgi_app()), 1)));
            got(&rx).await;
            rt::sleep(Duration::from_millis(100)).await;
            assert_eq!(pool.servers()[0].is_up(), passes, "protocol status {status}");
        });
    }
}
