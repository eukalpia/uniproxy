//! `http-check send-state`: the header carries HAProxy's fields for the server, with the weight and
//! the sessions of the pool. A fake answers 200 only to the header it wants, so an up server proves it.

use crate::support::check_all;

use std::cell::Cell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use uniproxy_acl::cond::AclSet;
use uniproxy_buf::Buf;
use uniproxy_config::model::{HealthCheck, InitState};
use uniproxy_core::health::CheckParams;
use uniproxy_core::lb::{Algo, Pool};
use uniproxy_rt::{self as rt, TcpListener};

/// A fake that answers 200 from the first request with `header` on, and 400 before. (The next check of
/// a server that is up says other things than the one that got it up.)
fn wants(header: &'static str) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Rc::new(Cell::new(false));
    rt::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let seen = seen.clone();
            rt::spawn(async move {
                let (r, buf) = s.recv(rt::buf_pool().get()).await;
                let Ok(n) = r else { return };
                let req = String::from_utf8_lossy(&buf.as_slice()[..n]).to_string();
                seen.set(seen.get() || req.contains(header));
                let status = if seen.get() { "200 OK" } else { "400 Bad" };
                let _ = s.send_all(Buf::from_vec(format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").into_bytes())).await;
            });
        }
    });
    addr
}

/// Whether the server is up after a check with `send_state`, when the server is `stopping` or not.
fn is_up(header: &'static str, stopping: bool) -> bool {
    rt::block_on(async move {
        let addr = wants(header);
        let h = HealthCheck {
            path: Some("/up".into()),
            every: Duration::from_millis(20),
            timeout: Duration::from_millis(300),
            rise: 1,
            fall: 1,
            init_state: InitState::FullyDown,
            send_state: true,
            ..HealthCheck::default()
        };
        let p = CheckParams::compile(&h, &AclSet::new()).unwrap();
        let pool = Pool::new(vec![(addr, 1, false)], Algo::RoundRobin);
        pool.servers()[0].set_stopping(stopping);
        rt::spawn(check_all(&pool, p));
        rt::sleep(Duration::from_millis(300)).await;
        pool.servers()[0].is_up()
    })
}

/// A server that starts down is not in the total weight of its pool (HAProxy `tot_weight` counts the
/// servers that take clients), but keeps its own weight.
#[test]
fn the_header_has_the_weight_sessions_and_queue_of_the_server() {
    assert!(is_up("weight=1/0; scur=0/0; qcur=0", false));
}

#[test]
fn a_stopping_server_says_nolb_in_the_header() {
    // The first check of a server that starts down: its counter is 0 and the rise is 1.
    assert!(is_up("X-Haproxy-Server-State: NOLB 0/1; address=", true));
    assert!(!is_up("X-Haproxy-Server-State: UP; address=", true));
}

/// The backend and the server are named as HAProxy names them: `name=<backend>/<server>`, and the
/// node comes after the name.
#[test]
fn the_header_names_the_backend_and_the_node() {
    uniproxy_core::health::set_node("node-a");
    let up = rt::block_on(async move {
        let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = l.local_addr().unwrap();
        rt::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                rt::spawn(async move {
                    let (r, buf) = s.recv(rt::buf_pool().get()).await;
                    let Ok(n) = r else { return };
                    let req = String::from_utf8_lossy(&buf.as_slice()[..n]).to_string();
                    let ok = req.contains("name=7/") && req.contains("; node=node-a; weight=");
                    let status = if ok { "200 OK" } else { "400 Bad" };
                    let _ = s.send_all(Buf::from_vec(format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").into_bytes())).await;
                });
            }
        });
        let h = HealthCheck {
            path: Some("/up".into()),
            every: Duration::from_millis(20),
            timeout: Duration::from_millis(300),
            rise: 1,
            fall: 1,
            init_state: InitState::FullyDown,
            send_state: true,
            ..HealthCheck::default()
        };
        let mut p = CheckParams::compile(&h, &AclSet::new()).unwrap();
        p.backend = Some("7".into());
        let pool = Pool::new(vec![(addr, 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, p));
        rt::sleep(Duration::from_millis(300)).await;
        pool.servers()[0].is_up()
    });
    assert!(up);
}
