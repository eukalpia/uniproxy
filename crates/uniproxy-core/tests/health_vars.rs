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
    let mut checks = ChecksBuilder::new(&l.pool.health, &l.pool.backend_tls, &acls).unwrap();
    let mut specs = Vec::new();
    for b in &l.pool.backends {
        checks.add(b, 1, &mut TlsBuilder::new(None)).unwrap();
        let uniproxy_config::model::Address::Ip(addr) = b.addr else { panic!("{b:?}") };
        specs.push(ServerSpec::of(b, &l.pool.server_socket, Addrs::named(addr.to_string(), vec![addr]), None, Introduction::default()));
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

/// A tcp check of one listener: `steps` are the YAML list items under `tcp:`; the server answers
/// `reply` once it has read `marker`, and the check must then pass (or fail, if `pass` is false).
fn run_tcp(steps: &str, reply: &'static [u8], marker: &'static [u8], pass: bool) -> Vec<u8> {
    rt::block_on(async {
        let (addr, rx) = listener(reply, marker);
        let src = format!(
            "tcp:\n  - listen: \":5432\"\n    health:\n      every: 1h\n      timeout: 1s\n      rise: 1\n      fall: 1\n      tcp:\n{steps}    to:\n      - addr: \"{addr}\"\n"
        );
        let pool = pool_of(&src);
        let got = received(&rx).await;
        let s = pool.servers()[0].clone();
        if pass {
            until(Duration::from_secs(5), "the check did not pass", || s.is_up()).await;
        } else {
            until(Duration::from_secs(5), "the check did not fail", || !s.is_up()).await;
        }
        got
    })
}

#[test]
fn a_send_binary_format_sends_its_bytes() {
    let got = run_tcp("        - send_binary_fmt: \"4f4b0d0a\"\n        - expect: {string: \"OK\"}\n", b"OK\r\n", b"\r\n", true);
    assert_eq!(got, b"OK\r\n");
}

#[test]
fn send_binary_sends_the_bytes_of_its_hex() {
    let got = run_tcp("        - send_binary: \"000141ff0d0a\"\n        - expect: {string: \"OK\"}\n", b"OK\r\n", b"\r\n", true);
    assert_eq!(got, b"\x00\x01A\xff\r\n");
}

#[test]
fn a_set_var_fmt_stores_a_format_for_the_next_send() {
    let steps = "        - set_var: {name: check.id, fmt: \"abc\"}\n        - send_fmt: \"%[var(check.id)]\\\\r\\\\n\"\n        - expect: {string: \"OK\"}\n";
    assert_eq!(run_tcp(steps, b"OK\r\n", b"\r\n", true), b"abc\r\n");
}

#[test]
fn an_unset_var_removes_the_variable_before_the_next_send() {
    let steps = "        - set_var: {name: check.id, expr: \"str(abc)\"}\n        - unset_var: check.id\n        - send_fmt: \"X%[var(check.id)]Y\\\\r\\\\n\"\n        - expect: {string: \"OK\"}\n";
    assert_eq!(run_tcp(steps, b"OK\r\n", b"\r\n", true), b"XY\r\n");
}

#[test]
fn a_condition_decides_whether_the_variable_is_set() {
    // ifnotset: the variable is not set yet, so it is set now.
    let set = "        - set_var: {name: check.id, expr: \"str(abc)\", cond: ifnotset}\n        - send_fmt: \"[%[var(check.id)]]\\\\r\\\\n\"\n        - expect: {string: \"OK\"}\n";
    assert_eq!(run_tcp(set, b"OK\r\n", b"\r\n", true), b"[abc]\r\n");
    // ifset: nothing is set yet, so this does nothing.
    let not_set = "        - set_var: {name: check.id, expr: \"str(abc)\", cond: ifset}\n        - send_fmt: \"[%[var(check.id)]]\\\\r\\\\n\"\n        - expect: {string: \"OK\"}\n";
    assert_eq!(run_tcp(not_set, b"OK\r\n", b"\r\n", true), b"[]\r\n");
}

#[test]
fn an_http_check_takes_a_format_variable_and_an_unset_before_the_request() {
    rt::block_on(async {
        let (addr, rx) = listener(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", b"\r\n\r\n");
        let src = format!(
            "tcp:\n  - listen: \":5432\"\n    health:\n      every: 1h\n      timeout: 1s\n      rise: 1\n      fall: 1\n      method: GET\n      path_fmt: \"/a%[var(check.kept)]b%[var(check.gone)]c\"\n      vars:\n        - set_var: {{name: check.kept, fmt: \"%[str(xy)]\"}}\n        - set_var: {{name: check.gone, expr: \"str(zz)\"}}\n        - unset_var: check.gone\n      expect:\n        - status: \"200\"\n    to:\n      - addr: \"{addr}\"\n"
        );
        let pool = pool_of(&src);
        let head = String::from_utf8(received(&rx).await).unwrap();
        assert!(head.starts_with("GET /axybc HTTP/1.1\r\n"), "{head}");
        let s = pool.servers()[0].clone();
        until(Duration::from_secs(5), "the 200 did not leave the server up", || s.is_up()).await;
    });
}
