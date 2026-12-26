//! The `comment` of a check rule: it is added to the reason of a failed check, and only the
//! rule it belongs to has it.

use crate::support::check_all;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_buf::Buf;
use uniproxy_config::model::{HttpRule, HttpTest, InitState, OnError};
use uniproxy_config::model::ExpectOpts;
use uniproxy_core::health::{CheckParams, HttpProbe, Probe, Step, Want};
use uniproxy_core::lb::{Algo, Pool};
use uniproxy_rt::{self as rt, TcpListener};

fn params(probe: Probe) -> CheckParams {
    CheckParams {
        port: None,
        addr: None,
        tls: None,
        send_proxy: None,
        socks4: None,
        own_tls: None,
        every: Duration::from_millis(20),
        timeout: Duration::from_millis(500),
        rise: 2,
        fall: 1,
        fastinter: None,
        downinter: None,
        init_state: InitState::FullyUp,
        log_checks: true,
        probe,
        agent: None,
        sni: None,
        observe: None,
        error_limit: 10,
        on_error: OnError::FailCheck,
        links: Vec::new(),
        comment: None,
        alpn: Arc::default(),
        port_expr: None,
        reuse: false,
        backend: None,
    }
}

/// Accepts each connection, writes `raw` and closes.
fn answer(raw: &'static [u8]) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    rt::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            rt::spawn(async move {
                let (r, _) = s.recv(rt::buf_pool().get()).await;
                if matches!(r, Ok(n) if n > 0) {
                    let _ = s.send_all(Buf::from_vec(raw.to_vec())).await;
                }
            });
        }
    });
    addr
}

/// Accepts each connection, writes `raw` at once (a banner) and closes.
fn greet(raw: &'static [u8]) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    rt::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            rt::spawn(async move {
                let _ = s.send_all(Buf::from_vec(raw.to_vec())).await;
            });
        }
    });
    addr
}

/// Runs one check against a server that `serve`s the address made from `raw`, until the check
/// has failed; returns the logged lines.
fn failing_lines(serve: fn(&'static [u8]) -> SocketAddr, raw: &'static [u8], p: CheckParams) -> Vec<String> {
    let (_, lines) = uniproxy_rt::note::capture(|| {
        rt::block_on(async {
            let addr = serve(raw);
            let pool = Pool::new(vec![(addr, 1, false)], Algo::RoundRobin);
            rt::spawn(check_all(&pool, p));
            let t = Instant::now();
            while pool.servers()[0].is_up() && t.elapsed() < Duration::from_secs(3) {
                rt::sleep(Duration::from_millis(5)).await;
            }
            assert!(!pool.servers()[0].is_up(), "the check must fail");
        })
    });
    lines
}

#[test]
fn the_comment_of_a_failed_expect_is_in_the_reason() {
    let steps = Arc::from(vec![
        Step::Expect(Want::Bytes(b"+PONG".to_vec()), Some("pong wanted".into()), ExpectOpts::default()),
    ]);
    // The server answers and closes: the expect fails on the closed connection.
    let lines = failing_lines(greet, b"HELLO\r\n", params(Probe::Sequence(steps)));
    let failed: Vec<&String> = lines.iter().filter(|l| l.contains("failed, reason:")).collect();
    assert!(failed.iter().any(|l| l.contains("reason: Layer4 closed before the expected reply comment: pong wanted,")), "{lines:?}");
}

#[test]
fn a_rule_that_held_says_nothing_of_the_one_that_did_not() {
    let steps = Arc::from(vec![
        Step::Send(b"PING\r\n".to_vec()),
        Step::Expect(Want::Bytes(b"HELLO".to_vec()), Some("hello wanted".into()), ExpectOpts::default()),
        Step::Expect(Want::Bytes(b"+PONG".to_vec()), None, ExpectOpts::default()),
    ]);
    let lines = failing_lines(answer, b"HELLO\r\n", params(Probe::Sequence(steps)));
    let failed: Vec<&String> = lines.iter().filter(|l| l.contains("failed, reason:")).collect();
    assert!(!failed.is_empty() && failed.iter().all(|l| !l.contains("comment:")), "{lines:?}");
}

#[test]
fn the_comment_of_a_failed_http_rule_is_in_the_reason() {
    let rules = vec![HttpRule {
        opts: ExpectOpts::default(),
        negate: false,
        test: HttpTest::Status(vec![(200, 200)]),
        comment: Some("need 200".into()),
    }];
    let probe = Probe::Http(Arc::new(HttpProbe::new("/", &rules, false)));
    let lines = failing_lines(answer, b"HTTP/1.1 500 no\r\ncontent-length: 0\r\nconnection: close\r\n\r\n", params(probe));
    assert!(
        lines.iter().any(|l| l.contains("wrong status or expectation (status 500) comment: need 200")),
        "{lines:?}"
    );
}

/// Of a `send` as well: the server is gone in the middle of it.
#[test]
fn the_comment_of_what_could_not_be_sent_is_in_the_reason() {
    let much = || vec![b'x'; 32 << 20];
    let sent = Arc::from(vec![Step::Comment("first".into()), Step::Send(b"PING".to_vec()), Step::Comment("the rest".into()), Step::Send(much())]);
    let lines = failing_lines(greet, b"HELLO", params(Probe::Sequence(sent)));
    assert!(lines.iter().any(|l| l.contains("Layer4 write error") && l.contains("comment: the rest,")), "{lines:?}");
    let mut probe = HttpProbe::new("/", &[], false);
    probe.body = Some(uniproxy_core::health::Body::Text(much()));
    probe.send_comment = Some("the request".into());
    let lines = failing_lines(greet, b"HELLO", params(Probe::Http(Arc::new(probe))));
    assert!(lines.iter().any(|l| l.contains("Layer4 write error") && l.contains("comment: the request,")), "{lines:?}");
}
