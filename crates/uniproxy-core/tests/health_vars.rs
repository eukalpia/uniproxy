//! Formats and variables of checks against real listeners: what a check sends is what the server
//! gets; a `proc.` variable set by one check is read by another.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener as StdListener};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_acl::cond::AclSet;
use uniproxy_core::announce::Introduction;
use uniproxy_core::health::{ChecksBuilder, run_checks};
use uniproxy_core::lb::{Addrs, Algo, Pool, ServerSpec};
use uniproxy_core::upstream::TlsBuilder;
use uniproxy_rt as rt;

/// A server that reads until `until` shows up, sends what it read to the test, and answers with
/// `reply` (which may be empty).
fn listener(reply: &'static [u8], until: &'static [u8]) -> (SocketAddr, Receiver<Vec<u8>>) {
    let l = StdListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for conn in l.incoming().flatten() {
            let mut s = conn;
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let mut got = Vec::new();
            let mut buf = [0u8; 1024];
            while !contains(&got, until) {
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                }
            }
            let _ = tx.send(got);
            let _ = s.write_all(reply);
        }
    });
    (addr, rx)
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// The pool of the configuration's one tcp listener, checked as the listener says.
fn pool_of(src: &str) -> Arc<Pool> {
    let l = uniproxy_config::from_yaml(src, "t.yaml").unwrap().tcp.remove(0);
    let acls = AclSet::new();
    let mut checks = ChecksBuilder::new(&l.health, &l.backend_tls, &acls).unwrap();
    let mut specs = Vec::new();
    for b in &l.backends {
        checks.add(b, 1, &mut TlsBuilder::new(None)).unwrap();
        let uniproxy_config::model::Address::Ip(addr) = b.addr else { panic!("{b:?}") };
        specs.push(ServerSpec::of(b, Addrs::named(addr.to_string(), vec![addr]), None, Introduction::default()));
    }
    let pool = Pool::with_limits(specs, Algo::RoundRobin);
    rt::spawn(run_checks(pool.clone(), checks.done()));
    pool
}

/// Polls `cond` until it holds; panics after `limit`.
async fn until(limit: Duration, what: &str, cond: impl Fn() -> bool) {
    let t = Instant::now();
    while !cond() {
        assert!(t.elapsed() < limit, "{what}");
        rt::sleep(Duration::from_millis(5)).await;
    }
}

/// Waits for what the server got, without blocking the runtime.
async fn received(rx: &Receiver<Vec<u8>>) -> Vec<u8> {
    let t = Instant::now();
    loop {
        if let Ok(v) = rx.try_recv() {
            return v;
        }
        assert!(t.elapsed() < Duration::from_secs(5), "the server got nothing");
        rt::sleep(Duration::from_millis(5)).await;
    }
}

#[test]
fn a_send_format_sends_the_variable_and_the_server_gets_it() {
    rt::block_on(async {
        let (addr, rx) = listener(b"OK\r\n", b"\r\n");
        let src = format!(
            "tcp:\n  - listen: \":5432\"\n    health:\n      every: 1h\n      timeout: 1s\n      rise: 1\n      fall: 1\n      tcp:\n        - set_var: {{name: check.id, expr: \"str(abc)\"}}\n        - send_fmt: \"HELLO %[var(check.id)]%[var(check.none)]\\\\r\\\\n\"\n        - expect: {{string: \"OK\"}}\n    to:\n      - addr: \"{addr}\"\n"
        );
        let pool = pool_of(&src);
        // What has no value sends nothing.
        assert_eq!(received(&rx).await, b"HELLO abc\r\n");
        let s = pool.servers()[0].clone();
        until(Duration::from_secs(5), "a passing check did not leave the server up", || s.is_up()).await;
    });
}

#[test]
fn a_reply_that_does_not_match_takes_the_server_down() {
    rt::block_on(async {
        let (addr, rx) = listener(b"NO\r\n", b"\r\n");
        let src = format!(
            "tcp:\n  - listen: \":5432\"\n    health:\n      every: 1h\n      timeout: 1s\n      rise: 1\n      fall: 1\n      tcp:\n        - send_fmt: \"PING\\\\r\\\\n\"\n        - expect: {{string: \"OK\"}}\n    to:\n      - addr: \"{addr}\"\n"
        );
        let pool = pool_of(&src);
        assert_eq!(received(&rx).await, b"PING\r\n");
        let s = pool.servers()[0].clone();
        until(Duration::from_secs(5), "the failing expect did not take the server down", || !s.is_up()).await;
    });
}

#[test]
fn an_http_check_builds_its_request_from_formats_and_variables() {
    rt::block_on(async {
        let (addr, rx) = listener(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", b"id=abc");
        let src = format!(
            "tcp:\n  - listen: \":5432\"\n    health:\n      every: 1h\n      timeout: 1s\n      rise: 1\n      fall: 1\n      method: POST\n      path_fmt: \"/x/%[var(check.id)]\"\n      headers: {{x-id: \"%[var(check.id)]\"}}\n      body_fmt: \"id=%[var(check.id)]\"\n      vars:\n        - set_var: {{name: check.id, expr: \"str(abc)\"}}\n      expect:\n        - status: \"200\"\n    to:\n      - addr: \"{addr}\"\n"
        );
        let pool = pool_of(&src);
        let head = String::from_utf8(received(&rx).await).unwrap();
        assert!(head.starts_with("POST /x/abc HTTP/1.1\r\n"), "{head}");
        assert!(head.contains("\r\nx-id: abc\r\n"), "{head}");
        assert!(head.contains("\r\ncontent-length: 6\r\n"), "{head}");
        assert!(head.ends_with("\r\n\r\nid=abc"), "{head}");
        let s = pool.servers()[0].clone();
        until(Duration::from_secs(5), "the 200 did not leave the server up", || s.is_up()).await;
    });
}

#[test]
fn a_proc_variable_set_by_one_check_is_read_by_another() {
    rt::block_on(async {
        // The first listener's check sets proc.shared (its send is after the set); the second's
        // check sends it. Only the process keeps it between the two.
        let (a, rx_a) = listener(b"OK\r\n", b"\r\n");
        let src_a = format!(
            "tcp:\n  - listen: \":5432\"\n    health:\n      every: 1h\n      timeout: 1s\n      tcp:\n        - set_var: {{name: proc.shared, expr: \"str(hello)\"}}\n        - send_fmt: \"A\\\\r\\\\n\"\n        - expect: {{string: \"OK\"}}\n    to:\n      - addr: \"{a}\"\n"
        );
        let _pool_a = pool_of(&src_a);
        assert_eq!(received(&rx_a).await, b"A\r\n");
        let (b, rx_b) = listener(b"OK\r\n", b"\r\n");
        let src_b = format!(
            "tcp:\n  - listen: \":5433\"\n    health:\n      every: 1h\n      timeout: 1s\n      tcp:\n        - send_fmt: \"%[var(proc.shared)]\\\\r\\\\n\"\n        - expect: {{string: \"OK\"}}\n    to:\n      - addr: \"{b}\"\n"
        );
        let _pool_b = pool_of(&src_b);
        assert_eq!(received(&rx_b).await, b"hello\r\n");
    });
}
