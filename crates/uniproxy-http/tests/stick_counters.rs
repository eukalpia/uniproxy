//! The counters of a stick table, for HTTP traffic of known size: every request is tracked by
//! `track-sc0`, and what the table says afterwards (`show table`) is compared with what was
//! sent and what the client received on the wire.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream as StdStream};
use std::time::Duration;

use crate::support;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// One step of a case: a request is sent whole and read to the end of the connection.
enum Step {
    Send(Vec<u8>),
}

/// What a case must leave in the table for 127.0.0.1, besides what its traffic makes.
struct Expect {
    req: u64,
    err: u64,
    fail: u64,
}

/// The backend: 404, 500, 501 and a broken answer (502 for the proxy) by path; 200 otherwise.
fn answer(s: &Seen) -> Vec<u8> {
    let path = s.head.split(' ').nth(1).unwrap_or("/").to_string();
    let status = match path.as_str() {
        "/404" => "404 Not Found",
        "/500" => "500 Internal Server Error",
        "/501" => "501 Not Implemented",
        "/broken" => return b"not http at all\r\n\r\n".to_vec(),
        _ => "200 OK",
    };
    format!("HTTP/1.1 {status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").into_bytes()
}

fn post(path: &str, body: usize) -> Vec<u8> {
    let mut v = format!("POST {path} HTTP/1.1\r\nHost: a.test\r\nContent-Length: {body}\r\nConnection: close\r\n\r\n").into_bytes();
    v.extend(std::iter::repeat_n(b'x', body));
    v
}

fn get(path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").into_bytes()
}

/// Sends `req`, and reads the answer until the proxy closes the connection. Returns its length.
fn exchange(addr: SocketAddr, req: &[u8]) -> u64 {
    let mut s = StdStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(req).unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    assert!(out.starts_with(b"HTTP/1.1 "), "{:?}", String::from_utf8_lossy(&out));
    out.len() as u64
}

/// One command line through `POST /api` on the admin endpoint.
fn api(admin: SocketAddr, cmd: &str) -> String {
    let req = format!("POST /api HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {TOKEN}\r\nContent-Length: {}\r\n\r\n{cmd}", cmd.len());
    String::from_utf8(one(admin, req.as_bytes()).unwrap().body).unwrap()
}

/// The entry of 127.0.0.1 in `show table t`, as `name -> value` (rates without their period;
/// `conn_cur` is the entry's `use=`).
fn entry(admin: SocketAddr) -> std::collections::HashMap<String, u64> {
    let out = api(admin, "show table t");
    // No entry yet: every counter is 0.
    let Some(line) = out.lines().find(|l| l.contains(" key=127.0.0.1 ")) else {
        return Default::default();
    };
    line.split(' ')
        .filter_map(|tok| {
            let (name, value) = tok.split_once('=')?;
            let name = name.split('(').next()?.rsplit(' ').next()?;
            // HAProxy prints the tracked connections as `use=`, not as a data type.
            let name = if name == "use" { "conn_cur" } else { name };
            Some((name.to_string(), value.parse().ok()?))
        })
        .collect()
}

/// A proxy with `t` tracking every request, and its admin endpoint.
fn rig(backend: SocketAddr) -> (SocketAddr, SocketAddr) {
    let yaml = format!(
        "api: {{ token: \"{TOKEN}\" }}\n\
         stick_tables:\n\
         \x20 t: {{ type: ip, size: 1k, expire: 1m, store: [\"http_req_cnt\", \"http_err_cnt\", \"http_fail_cnt\", \"conn_cnt\", \"conn_cur\", \"bytes_in_cnt\", \"bytes_out_cnt\"] }}\n\
         sites:\n\
         \x20 a.test:\n\
         \x20   to: [\"{backend}\"]\n\
         \x20   health: off\n\
         \x20   http_request:\n\
         \x20     - \"track-sc0 src table t\"\n\
         \x20     - \"deny status 403 if {{ path_beg /secret }}\"\n"
    );
    let svc = service(&yaml, HttpOptions::default());
    check_servers(&svc);
    (front(&svc, None), admin_of(&svc, Some(TOKEN)))
}

/// Waits until the table shows no connection left: a vanished client is noticed a little later.
fn settled(admin: SocketAddr) -> std::collections::HashMap<String, u64> {
    for _ in 0..200 {
        let e = entry(admin);
        if e.get("conn_cur") == Some(&0) {
            return e;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    entry(admin)
}

#[test]
fn http_counters_match_the_traffic_on_the_wire() {
    struct Case {
        name: &'static str,
        steps: Vec<Step>,
        expect: Expect,
    }
    let cases = vec![
        Case {
            name: "three requests with bodies of known length",
            steps: vec![Step::Send(post("/a", 5)), Step::Send(post("/b", 100)), Step::Send(post("/c", 1000))],
            expect: Expect { req: 3, err: 0, fail: 0 },
        },
        Case {
            name: "a 404 is an error, a 500 a failure, a 501 neither",
            steps: vec![Step::Send(get("/404")), Step::Send(get("/500")), Step::Send(get("/501"))],
            expect: Expect { req: 3, err: 1, fail: 1 },
        },
        Case {
            name: "a denied request is counted as an error and reaches no server",
            steps: vec![Step::Send(get("/secret")), Step::Send(get("/ok"))],
            expect: Expect { req: 2, err: 1, fail: 0 },
        },
        Case {
            name: "a server that answers nothing sensible: the proxy's 502 is a failure",
            steps: vec![Step::Send(get("/broken"))],
            expect: Expect { req: 1, err: 0, fail: 1 },
        },
    ];
    rt::block_on(async move {
        let b = backend(answer);
        let (front, admin) = rig(b.addr);
        let results = client(move || {
            let mut results = Vec::new();
            for case in cases {
                let before = settled(admin);
                let (name, expect, steps) = (case.name, case.expect, case.steps);
                let (mut sent, mut received) = (0u64, 0u64);
                for step in &steps {
                    match step {
                        Step::Send(req) => {
                            sent += req.len() as u64;
                            received += exchange(front, req);
                        }
                    }
                }
                results.push((name, expect, before, settled(admin), sent, received));
            }
            results
        })
        .await;
        for (name, expect, before, after, sent, received) in results {
            let d = |k: &str| after.get(k).copied().unwrap_or(0).wrapping_sub(before.get(k).copied().unwrap_or(0));
            assert_eq!(d("http_req_cnt"), expect.req, "{name}: http_req_cnt");
            assert_eq!(d("conn_cnt"), expect.req, "{name}: conn_cnt");
            assert_eq!(d("http_err_cnt"), expect.err, "{name}: http_err_cnt {before:?} {after:?}");
            assert_eq!(d("http_fail_cnt"), expect.fail, "{name}: http_fail_cnt {before:?} {after:?}");
            assert_eq!(after.get("conn_cur"), Some(&0), "{name}: conn_cur goes down again");
            assert_eq!(d("bytes_in_cnt"), sent, "{name}: bytes_in_cnt is what the client sent");
            assert_eq!(d("bytes_out_cnt"), received, "{name}: bytes_out_cnt is what the client received");
        }
    });
}

/// A client that leaves in the middle of its body is no failure of the server: HAProxy counts no
/// status for it, so `http_fail_cnt` stays 0.
#[test]
fn a_client_that_vanishes_is_no_failure_of_the_server() {
    rt::block_on(async move {
        let b = backend(answer);
        let (front, admin) = rig(b.addr);
        let (before, after) = client(move || {
            let before = settled(admin);
            let mut s = StdStream::connect(front).unwrap();
            s.write_all(b"POST /v HTTP/1.1\r\nHost: a.test\r\nContent-Length: 100\r\n\r\n0123456789").unwrap();
            drop(s);
            (before, settled(admin))
        })
        .await;
        let d = |k: &str| after.get(k).copied().unwrap_or(0).wrapping_sub(before.get(k).copied().unwrap_or(0));
        assert_eq!(d("http_req_cnt"), 1);
        assert_eq!(d("http_fail_cnt"), 0, "a vanished client: {before:?} {after:?}");
        assert_eq!(after.get("conn_cur"), Some(&0));
    });
}
