//! A check whose `host` is empty sends no Host header, as HAProxy's `option httpchk` does with
//! HTTP/1.0. The fake answers 200 only to the request it wants: the request line, and no Host.

use crate::support::check_all;

use std::net::SocketAddr;
use std::time::Duration;

use uniproxy_acl::cond::AclSet;
use uniproxy_buf::Buf;
use uniproxy_config::model::{HealthCheck, InitState};
use uniproxy_core::health::CheckParams;
use uniproxy_core::lb::{Algo, Pool};
use uniproxy_rt::{self as rt, TcpListener};

/// A fake that answers 200 when the request starts with `line` and has a Host header exactly when
/// `host_in_request` says, and 400 otherwise.
fn wants(line: &'static str, host_in_request: bool) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    rt::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            rt::spawn(async move {
                let (r, buf) = s.recv(rt::buf_pool().get()).await;
                let Ok(n) = r else { return };
                let req = &buf.as_slice()[..n];
                let has_host = req.windows(7).any(|w| w.eq_ignore_ascii_case(b"\r\nhost:"));
                let ok = req.starts_with(line.as_bytes()) && has_host == host_in_request;
                let status = if ok { "200 OK" } else { "400 Bad" };
                let _ = s.send_all(Buf::from_vec(format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").into_bytes())).await;
            });
        }
    });
    addr
}

fn check(host: Option<&str>, version: Option<&str>) -> CheckParams {
    let h = HealthCheck {
        path: Some("/probe".into()),
        method: "OPTIONS".into(),
        every: Duration::from_millis(20),
        timeout: Duration::from_millis(200),
        rise: 1,
        fall: 1,
        init_state: InitState::FullyDown,
        host: host.map(str::to_string),
        version: version.map(str::to_string),
        ..HealthCheck::default()
    };
    CheckParams::compile(&h, &AclSet::new()).unwrap()
}

/// Whether a server that answers to `line` (with no Host) is up after checks run against it.
fn is_up(line: &'static str, params: CheckParams) -> bool {
    rt::block_on(async move {
        let addr = wants(line, false);
        let pool = Pool::new(vec![(addr, 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, params));
        rt::sleep(Duration::from_millis(300)).await;
        pool.servers()[0].is_up()
    })
}

#[test]
fn an_empty_host_sends_http_1_0_without_a_host_header() {
    assert!(is_up("OPTIONS /probe HTTP/1.0\r\n", check(Some(""), Some("HTTP/1.0"))));
}

#[test]
fn a_host_that_is_not_empty_is_still_sent() {
    let up = rt::block_on(async move {
        let addr = wants("OPTIONS /probe HTTP/1.0\r\nhost: www.test\r\n", true);
        let pool = Pool::new(vec![(addr, 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, check(Some("www.test"), Some("HTTP/1.0"))));
        rt::sleep(Duration::from_millis(300)).await;
        pool.servers()[0].is_up()
    });
    assert!(up);
}
