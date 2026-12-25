//! The `expect` forms of a tcp-check that a test of the reply cannot do with a plain string:
//! `rbinary` (a regular expression over the reply in hex), `string-lf` and `binary-lf` (a log-format
//! string, read when the step runs). A fake answers once; a server that is up proves the match held.

use crate::support::check_all;

use std::net::SocketAddr;
use std::time::Duration;

use uniproxy_acl::cond::AclSet;
use uniproxy_buf::Buf;
use uniproxy_config::model::{ExpectOpts, HealthCheck, InitState, TcpExpect, TcpStep};
use uniproxy_core::health::CheckParams;
use uniproxy_core::lb::{Algo, Pool};
use uniproxy_rt::{self as rt, TcpListener};

/// A fake that sends `raw` after the first read.
fn replies(raw: &'static [u8]) -> SocketAddr {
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

/// Whether the server is up after a check with one step that expects `want`, once it answered.
fn up_with(raw: &'static [u8], want: TcpExpect) -> bool {
    rt::block_on(async move {
        let addr = replies(raw);
        let h = HealthCheck {
            every: Duration::from_millis(20),
            timeout: Duration::from_millis(300),
            rise: 1,
            fall: 1,
            init_state: InitState::FullyDown,
            tcp_steps: vec![TcpStep::Send(b"PING".to_vec()), TcpStep::Expect(want, None, ExpectOpts::default())],
            ..HealthCheck::tcp()
        };
        let p = CheckParams::compile(&h, &AclSet::new()).unwrap();
        let pool = Pool::new(vec![(addr, 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, p));
        rt::sleep(Duration::from_millis(300)).await;
        pool.servers()[0].is_up()
    })
}

/// `\x00\x01OK` in hex: 00 01 4f 4b.
const REPLY: &[u8] = b"\x00\x01OK";

#[test]
fn rbinary_matches_the_reply_in_hex() {
    assert!(up_with(REPLY, TcpExpect::RBinary("^00014f4b$".into())));
    assert!(!up_with(REPLY, TcpExpect::RBinary("^4f4b".into())), "the regex is over the whole hex reply");
}

#[test]
fn string_lf_renders_its_format_and_matches_the_reply() {
    assert!(up_with(REPLY, TcpExpect::StringLf("%[str(OK)]".into())));
    assert!(!up_with(REPLY, TcpExpect::StringLf("%[str(NO)]".into())));
}

#[test]
fn binary_lf_renders_hex_digits_into_bytes() {
    assert!(up_with(REPLY, TcpExpect::BinaryLf("%[str(00014f4b)]".into())));
    assert!(!up_with(REPLY, TcpExpect::BinaryLf("%[str(0002)]".into())));
}

#[test]
fn a_negated_string_lf_holds_when_the_text_is_not_there() {
    assert!(up_with(REPLY, TcpExpect::Not(Box::new(TcpExpect::StringLf("%[str(NO)]".into())))));
    assert!(!up_with(REPLY, TcpExpect::Not(Box::new(TcpExpect::StringLf("%[str(OK)]".into())))));
}
