use crate::support::check_all;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_config::model::{InitState, OnError};
use uniproxy_core::health::{CheckParams, HttpProbe, Probe};
use uniproxy_core::lb::{Algo, Pool};
use uniproxy_rt::{self as rt, TcpListener};

pub(crate) fn fast_params() -> CheckParams {
    CheckParams {
        port: None,
        addr: None,
        tls: None,
        send_proxy: None,
        socks4: None,
        own_tls: None,
        every: Duration::from_millis(20),
        timeout: Duration::from_millis(50),
        rise: 2,
        fall: 3,
        fastinter: None,
        downinter: None,
        init_state: InitState::FullyUp,
        log_checks: false,
        probe: Probe::Connect,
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

/// An address where nothing listens: the system gives port 1 to nobody, not to a test that runs at
/// the same time either.
fn dead_addr() -> SocketAddr {
    ([127, 0, 0, 1], 1).into()
}

/// Polls `cond` every 5 ms until it holds or `limit` passes; returns the elapsed time.
async fn wait_for(limit: Duration, cond: impl Fn() -> bool) -> Option<Duration> {
    let t = Instant::now();
    while t.elapsed() < limit {
        if cond() {
            return Some(t.elapsed());
        }
        rt::sleep(Duration::from_millis(5)).await;
    }
    None
}

#[test]
fn server_goes_down_after_fall_failures() {
    rt::block_on(async {
        let pool = Pool::new(vec![(dead_addr(), 1, false)], Algo::RoundRobin);
        assert!(pool.servers()[0].is_up(), "servers start up");
        let t = Instant::now();
        rt::spawn(check_all(&pool, fast_params()));
        let p = pool.clone();
        let took = wait_for(Duration::from_secs(2), move || !p.servers()[0].is_up()).await;
        let took = took.expect("never went down");
        // fall = 3 checks 20 ms apart: not before the third check.
        assert!(took >= Duration::from_millis(35), "went down too early: {took:?}");
        // The statistics count the checks that brought it down, and none after that.
        rt::sleep(Duration::from_millis(100)).await;
        let past = pool.servers()[0].past();
        assert_eq!((past.failed_checks, past.went_down), (3, 1));
        assert!(past.unchanged_for >= Duration::from_millis(90) && past.unchanged_for < t.elapsed(), "{past:?}");
    });
}

#[test]
fn server_comes_back_after_rise_successes() {
    rt::block_on(async {
        // Nothing listens there yet, and the system gives such a port to nobody else.
        let from = std::process::id();
        let mut ports = (0..22_000).map(|n| SocketAddr::from(([127, 0, 0, 1], 10_000 + (from.wrapping_add(n) % 22_000) as u16)));
        let addr = ports.find(|a| std::net::TcpListener::bind(a).is_ok()).unwrap();
        let pool = Pool::new(vec![(addr, 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, fast_params()));
        let p = pool.clone();
        wait_for(Duration::from_secs(2), move || !p.servers()[0].is_up()).await.expect("down");
        // Bring the server up on the same port.
        let l = TcpListener::bind(addr).unwrap();
        rt::spawn(async move {
            loop {
                let _ = l.accept().await;
            }
        });
        let p = pool.clone();
        wait_for(Duration::from_secs(2), move || p.servers()[0].is_up()).await.expect("never came back");
    });
}

#[test]
fn unreachable_server_times_out_and_goes_down() {
    rt::block_on(async {
        // TEST-NET-1 (RFC 5737): never routed, connect hangs until our timeout.
        let pool = Pool::new(vec![("192.0.2.1:9".parse().unwrap(), 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, fast_params()));
        let p = pool.clone();
        wait_for(Duration::from_secs(3), move || !p.servers()[0].is_up()).await.expect("never went down");
    });
}

#[test]
fn healthy_server_stays_up() {
    rt::block_on(async {
        let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = l.local_addr().unwrap();
        rt::spawn(async move {
            loop {
                let _ = l.accept().await;
            }
        });
        let pool = Pool::new(vec![(addr, 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, fast_params()));
        let t = Instant::now();
        while t.elapsed() < Duration::from_millis(300) {
            assert!(pool.servers()[0].is_up());
            rt::sleep(Duration::from_millis(10)).await;
        }
    });
}

#[test]
fn each_server_is_checked_independently() {
    rt::block_on(async {
        let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let live = l.local_addr().unwrap();
        rt::spawn(async move {
            loop {
                let _ = l.accept().await;
            }
        });
        let pool: Arc<Pool> = Pool::new(vec![(live, 1, false), (dead_addr(), 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, fast_params()));
        let p = pool.clone();
        wait_for(Duration::from_secs(2), move || !p.servers()[1].is_up()).await.expect("dead never down");
        assert!(pool.servers()[0].is_up());
    });
}

/// HTTP backend in the runtime answering every request with `status`.
fn http_backend(status: u16) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    rt::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            rt::spawn(async move {
                let (r, _) = s.recv(rt::buf_pool().get()).await;
                if matches!(r, Ok(n) if n > 0) {
                    let resp = format!("HTTP/1.1 {status} X\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
                    let _ = s.send_all(uniproxy_buf::Buf::from_vec(resp.into_bytes())).await;
                }
            });
        }
    });
    addr
}

fn http_params(path: &str) -> CheckParams {
    CheckParams { probe: Probe::Http(Arc::new(HttpProbe::new(path, &[], false))), ..fast_params() }
}

#[test]
fn http_check_500_goes_down_and_200_stays_up() {
    rt::block_on(async {
        let pool = Pool::new(vec![(http_backend(500), 1, false), (http_backend(200), 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, http_params("/health")));
        let p = pool.clone();
        wait_for(Duration::from_secs(2), move || !p.servers()[0].is_up()).await.expect("500 server never went down");
        assert!(pool.servers()[1].is_up(), "200 server must stay up");
    });
}

#[test]
fn http_check_accepts_a_listening_socket_that_never_answers_as_failure() {
    rt::block_on(async {
        // Accepts TCP but never sends a status line: a TCP check would pass, HTTP must not.
        let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = l.local_addr().unwrap();
        rt::spawn(async move {
            let mut keep = Vec::new();
            while let Ok((s, _)) = l.accept().await {
                keep.push(s);
            }
        });
        let pool = Pool::new(vec![(addr, 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, http_params("/")));
        let p = pool.clone();
        wait_for(Duration::from_secs(2), move || !p.servers()[0].is_up()).await.expect("silent server never went down");
    });
}
