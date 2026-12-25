//! The HTTP version of the request line of a check (`option httpchk <method> <uri> <version>`,
//! `http-check send ver`). The fake answers 200 only to the request line it wants, so a server
//! that is up proves the check sent that line.

use crate::support::check_all;

use std::net::SocketAddr;
use std::time::Duration;

use uniproxy_acl::cond::AclSet;
use uniproxy_buf::Buf;
use uniproxy_config::model::{HealthCheck, InitState};
use uniproxy_core::health::CheckParams;
use uniproxy_core::lb::{Algo, Pool};
use uniproxy_rt::{self as rt, TcpListener};

/// A fake that answers 200 when the request starts with `line` and 400 otherwise.
fn wants(line: &'static str) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    rt::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            rt::spawn(async move {
                let (r, buf) = s.recv(rt::buf_pool().get()).await;
                let Ok(n) = r else { return };
                let req = &buf.as_slice()[..n];
                let status = if req.starts_with(line.as_bytes()) { "200 OK" } else { "400 Bad" };
                let _ = s.send_all(Buf::from_vec(format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").into_bytes())).await;
            });
        }
    });
    addr
}

/// An HTTP check of `/probe` that starts down and is up after one good answer.
fn check(version: Option<&str>) -> CheckParams {
    let h = HealthCheck {
        path: Some("/probe".into()),
        method: "HEAD".into(),
        every: Duration::from_millis(20),
        timeout: Duration::from_millis(200),
        rise: 1,
        fall: 1,
        init_state: InitState::FullyDown,
        version: version.map(str::to_string),
        ..HealthCheck::default()
    };
    CheckParams::compile(&h, &AclSet::new()).unwrap()
}

/// Whether a server that answers to `line` is up after checks with `version` run against it.
fn is_up(line: &'static str, version: Option<&'static str>) -> bool {
    rt::block_on(async move {
        let addr = wants(line);
        let pool = Pool::new(vec![(addr, 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, check(version)));
        rt::sleep(Duration::from_millis(300)).await;
        pool.servers()[0].is_up()
    })
}

#[test]
fn version_1_0_puts_http_1_0_on_the_request_line() {
    assert!(is_up("HEAD /probe HTTP/1.0\r\n", Some("HTTP/1.0")));
}

#[test]
fn without_a_version_the_request_line_is_http_1_1() {
    assert!(is_up("HEAD /probe HTTP/1.1\r\n", None));
    assert!(!is_up("HEAD /probe HTTP/1.0\r\n", None), "the default must not be HTTP/1.0");
}

#[test]
fn version_1_1_is_not_1_0() {
    assert!(!is_up("HEAD /probe HTTP/1.0\r\n", Some("HTTP/1.1")));
}
