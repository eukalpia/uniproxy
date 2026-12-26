//! Checks over UDP: a datagram and its answer, and a query for a name.

use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use uniproxy_acl::cond::AclSet;
use uniproxy_config::model::{CheckKind, HealthCheck, InitState};
use uniproxy_core::health::CheckParams;
use uniproxy_core::lb::{Algo, Pool, ServerSpec};
use uniproxy_rt as rt;

use crate::support::check_all;

/// A server that gives `answer` to a datagram while `on`, and says nothing when that is `None`.
fn server(answer: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + 'static) -> (SocketAddr, Arc<AtomicBool>) {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let (addr, on) = (s.local_addr().unwrap(), Arc::new(AtomicBool::new(true)));
    let is_on = on.clone();
    std::thread::spawn(move || {
        let mut buf = [0; 2048];
        while let Ok((n, from)) = s.recv_from(&mut buf) {
            if let Some(said) = answer(&buf[..n]).filter(|_| is_on.load(Ordering::Relaxed)) {
                let _ = s.send_to(&said, from);
            }
        }
    });
    (addr, on)
}

fn check(kind: CheckKind) -> CheckParams {
    let h = HealthCheck {
        kind,
        rise: 1,
        fall: 1,
        every: Duration::from_millis(20),
        timeout: Duration::from_millis(200),
        init_state: InitState::FullyDown,
        ..HealthCheck::tcp()
    };
    CheckParams::compile(&h, &AclSet::new()).unwrap()
}

async fn becomes(pool: &Pool, up: bool) {
    let since = Instant::now();
    while pool.servers()[0].is_up() != up {
        assert!(since.elapsed() < Duration::from_secs(5), "still {}", !up);
        rt::sleep(Duration::from_millis(5)).await;
    }
}

/// Whether a server with these answers passes, seen over several checks.
fn passes(kind: CheckKind, addr: SocketAddr) -> bool {
    rt::block_on(async move {
        let pool = Pool::with_limits(vec![ServerSpec::new(addr)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, check(kind)));
        // It counts as up until the task has begun.
        rt::sleep(Duration::from_millis(5)).await;
        let until = Instant::now() + Duration::from_millis(700);
        while Instant::now() < until && !pool.servers()[0].is_up() {
            rt::sleep(Duration::from_millis(5)).await;
        }
        pool.servers()[0].is_up()
    })
}

#[test]
fn a_server_goes_and_comes_with_its_answers() {
    let (addr, on) = server(|q| (q == b"ping").then(|| b"+pong 1".to_vec()));
    rt::block_on(async move {
        let pool = Pool::with_limits(vec![ServerSpec::new(addr)], Algo::RoundRobin);
        let kind = CheckKind::Udp { send: b"ping".to_vec(), begins: b"+".to_vec(), contains: b"pong".to_vec() };
        rt::spawn(check_all(&pool, check(kind)));
        becomes(&pool, true).await;
        on.store(false, Ordering::Relaxed);
        becomes(&pool, false).await;
        on.store(true, Ordering::Relaxed);
        becomes(&pool, true).await;
    });
}

#[test]
fn only_an_answer_that_looks_right_is_good() {
    let (addr, _on) = server(|_| Some(b"+pong".to_vec()));
    let kind = |begins: &[u8], contains: &[u8]| CheckKind::Udp { send: b"ping".to_vec(), begins: begins.to_vec(), contains: contains.to_vec() };
    assert!(passes(kind(b"", b""), addr), "any will do");
    assert!(!passes(kind(b"pong", b""), addr), "it does not begin so");
    assert!(!passes(kind(b"+", b"pang"), addr));
}

/// There are servers that answer to that (RFC 868).
#[test]
fn an_empty_datagram_is_a_question_too() {
    let (addr, _on) = server(|q| q.is_empty().then(|| b"time".to_vec()));
    let kind = |send: &[u8]| CheckKind::Udp { send: send.to_vec(), begins: Vec::new(), contains: b"time".to_vec() };
    assert!(passes(kind(b""), addr));
    assert!(!passes(kind(b"?"), addr));
    // An empty answer is one as well, if any will do.
    let (addr, _on) = server(|_| Some(Vec::new()));
    assert!(passes(CheckKind::Udp { send: Vec::new(), begins: Vec::new(), contains: Vec::new() }, addr));
}

#[test]
fn a_port_that_is_closed_fails() {
    // (The system gives this port to nobody.)
    let gone = SocketAddr::from(([127, 0, 0, 1], 1));
    assert!(!passes(CheckKind::Dns { name: "a.test".into() }, gone));
}

#[test]
fn a_name_server_is_good_whatever_it_answers_to_the_question() {
    let answer = |change: fn(&mut Vec<u8>)| {
        move |q: &[u8]| {
            let mut a = q.to_vec();
            a[2] |= 0x80;
            change(&mut a);
            Some(a)
        }
    };
    let kind = || CheckKind::Dns { name: "example.org".into() };
    // REFUSED, and without the question.
    assert!(passes(kind(), server(answer(|a| { a[3] = 5; a.truncate(12) })).0));
    // The id of somebody else, and the question itself.
    assert!(!passes(kind(), server(answer(|a| a[0] ^= 1)).0));
    assert!(!passes(kind(), server(|q| Some(q.to_vec())).0));
}
