use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_core::health::{CheckParams, run_tcp_checks};
use uniproxy_core::lb::{Algo, Pool};
use uniproxy_rt::{self as rt, TcpListener};

const FAST: CheckParams = CheckParams {
    every: Duration::from_millis(20),
    timeout: Duration::from_millis(50),
    rise: 2,
    fall: 3,
};

/// A port that refuses connections (bound and released).
fn dead_addr() -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap()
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
        rt::spawn(run_tcp_checks(pool.clone(), FAST));
        let p = pool.clone();
        let took = wait_for(Duration::from_secs(2), move || !p.servers()[0].is_up()).await;
        let took = took.expect("never went down");
        // fall = 3 checks 20 ms apart: not before the third check.
        assert!(took >= Duration::from_millis(35), "went down too early: {took:?}");
    });
}

#[test]
fn server_comes_back_after_rise_successes() {
    rt::block_on(async {
        let addr = dead_addr();
        let pool = Pool::new(vec![(addr, 1, false)], Algo::RoundRobin);
        rt::spawn(run_tcp_checks(pool.clone(), FAST));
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
        rt::spawn(run_tcp_checks(pool.clone(), FAST));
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
        rt::spawn(run_tcp_checks(pool.clone(), FAST));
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
        rt::spawn(run_tcp_checks(pool.clone(), FAST));
        let p = pool.clone();
        wait_for(Duration::from_secs(2), move || !p.servers()[1].is_up()).await.expect("dead never down");
        assert!(pool.servers()[0].is_up());
    });
}
