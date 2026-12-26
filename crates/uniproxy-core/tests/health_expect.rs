//! The options of `expect` against real listeners: when a reply is judged, what drains the server
//! in place of a failed check, and `send_state`, which puts the state of the server into the
//! request.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener as StdListener};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use uniproxy_acl::cond::AclSet;
use uniproxy_core::announce::Introduction;
use uniproxy_core::health::{ChecksBuilder, run_checks};
use uniproxy_core::lb::{Addrs, AdminState, Algo, Pool, ServerSpec};
use uniproxy_core::upstream::TlsBuilder;
use uniproxy_rt as rt;

/// Reads until `until`, sends what it read to the test, writes `reply`, and closes.
fn once(reply: &'static [u8], until: &'static [u8]) -> (SocketAddr, Receiver<Vec<u8>>) {
    serve(move |mut s, _| {
        let _ = s.write_all(reply);
    }, until)
}

/// Reads until `until`, then holds the connection open for a few seconds.
fn silent(until: &'static [u8]) -> SocketAddr {
    serve(|s, _| {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(4));
            drop(s);
        });
    }, until).0
}

fn serve(
    mut each: impl FnMut(std::net::TcpStream, Vec<u8>) + Send + 'static,
    until: &'static [u8],
) -> (SocketAddr, Receiver<Vec<u8>>) {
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
            let _ = tx.send(got.clone());
            each(s, got);
        }
    });
    (addr, rx)
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn pool_of(src: &str) -> std::sync::Arc<Pool> {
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

/// The config of one tcp listener with one server at `addr`: a check of `steps` once an hour,
/// one failure takes the server down.
fn one(addr: SocketAddr, steps: &str) -> String {
    format!(
        "tcp:\n  - listen: \":5432\"\n    health:\n      every: 1h\n      timeout: 1s\n      rise: 1\n      fall: 1\n      tcp: [{steps}]\n    to:\n      - addr: \"{addr}\"\n"
    )
}

/// What the server got, without blocking the runtime that runs the check.
async fn got(rx: &Receiver<Vec<u8>>) -> Vec<u8> {
    let t = Instant::now();
    loop {
        if let Ok(v) = rx.try_recv() {
            return v;
        }
        assert!(t.elapsed() < Duration::from_secs(5), "the server got nothing");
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

/// What becomes of a server that answers `PING` with `reply` and closes, by the step `expect`: whether it is up, and stopping.
fn after(reply: &'static [u8], expect: &str) -> (bool, bool) {
    let mut state = None;
    rt::block_on(async {
        let (addr, rx) = once(reply, b"\r\n");
        let pool = pool_of(&one(addr, &format!("{{send_fmt: \"PING\\\\r\\\\n\"}}, {{expect: {expect}}}")));
        let _ = got(&rx).await;
        let s = pool.servers()[0].clone();
        let started = Instant::now();
        while started.elapsed() < Duration::from_millis(300) && s.is_up() && !s.is_stopping() {
            rt::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(s.admin_state(), AdminState::Ready, "that is for the operator to say");
        state = Some((s.is_up(), s.is_stopping()));
    });
    state.unwrap()
}

const WELL: (bool, bool) = (true, false);
const DRAINED: (bool, bool) = (true, true);
const DOWN: (bool, bool) = (false, false);

/// As in HAProxy, the end of the reply judges it too.
#[test]
fn a_reply_is_judged_when_min_recv_bytes_or_its_end_have_come() {
    assert_eq!(after(b"OK\r\n", "{string: OK, min_recv: 10}"), WELL);
    assert_eq!(after(b"NO\r\n", "{string: OK, min_recv: 2}"), DOWN);
    assert_eq!(after(b"OK\r\n", "{string: OK}"), WELL);
}

#[test]
fn a_rule_that_does_not_hold_drains_the_server_when_told_so() {
    assert_eq!(after(b"NO\r\n", "{string: OK, on_mismatch: drain}"), DRAINED);
    assert_eq!(after(b"OK\r\n", "{string: OK, on_mismatch: drain}"), WELL);
}

#[test]
fn the_last_rule_that_holds_drains_the_server_when_told_so() {
    assert_eq!(after(b"OK\r\n", "{string: OK, on_match: drain}"), DRAINED);
    assert_eq!(after(b"NO\r\n", "{string: OK, on_match: drain}"), DOWN);
}

#[test]
fn a_rule_turned_around_holds_when_the_bytes_are_not_there() {
    assert_eq!(after(b"OK\r\n", "{\"!string\": ERR}"), WELL);
    assert_eq!(after(b"ERR\r\n", "{\"!string\": ERR}"), DOWN);
    // A server that says nothing is not well, whatever it was not to say.
    assert_eq!(after(b"", "{\"!string\": ERR}"), DOWN);
}

#[test]
fn a_silent_server_is_down_with_the_comment_of_the_step_it_was_asked_in() {
    let (_, lines) = rt::note::capture(|| {
        rt::block_on(async {
            let addr = silent(b"\r\n");
            let steps = "{send_fmt: \"PING\\\\r\\\\n\"}, {expect: {string: OK, comment: pong wanted}}";
            let pool = pool_of(&one(addr, steps).replace("timeout: 1s", "timeout: 300ms"));
            let s = pool.servers()[0].clone();
            settle(Duration::from_secs(5), || !s.is_up(), "a silent server must be down").await;
        });
    });
    assert!(lines.iter().any(|l| l.contains("Layer7 timeout comment: pong wanted")), "{lines:?}");
}

#[test]
fn send_state_puts_the_server_state_into_the_request() {
    rt::block_on(async {
        let (addr, rx) = once(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", b"\r\n\r\n");
        let src = format!(
            "tcp:\n  - listen: \":5432\"\n    health:\n      every: 1h\n      timeout: 1s\n      rise: 1\n      fall: 1\n      path: /up\n      send_state: true\n      expect: [{{status: \"200\"}}]\n    to:\n      - addr: \"{addr}\"\n"
        );
        let _pool = pool_of(&src);
        let head = String::from_utf8(got(&rx).await).unwrap();
        let want = format!("X-Haproxy-Server-State: UP; address=127.0.0.1; port={}; name=127.0.0.1:{}", addr.port(), addr.port());
        assert!(head.contains(&want), "{head}");
    });
}
