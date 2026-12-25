//! A named check of the `checks` section, refined by `use:` at a server, against a real HTTP
//! server: the server goes DOWN while the check fails and comes back when it passes again.

use uniproxy_acl::cond::AclSet;
use uniproxy_core::announce::Introduction;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener as StdListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use uniproxy_core::health::{ChecksBuilder, run_checks};
use uniproxy_core::lb::{Addrs, Algo, Pool, ServerSpec};
use uniproxy_core::upstream::TlsBuilder;
use uniproxy_rt as rt;

/// An HTTP server: `GET /health` gets 200 while `healthy`, 503 otherwise; other paths get 404.
fn http_server(healthy: Arc<AtomicBool>) -> SocketAddr {
    let l = StdListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(mut s) = conn else { continue };
            let healthy = healthy.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 1024];
                let n = s.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let status = if !head.starts_with("GET /health ") {
                    "404 Not Found"
                } else if healthy.load(Ordering::SeqCst) {
                    "200 OK"
                } else {
                    "503 Service Unavailable"
                };
                let _ = s.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes());
            });
        }
    });
    addr
}

/// Polls `cond` until it holds; panics after `limit`.
async fn until(limit: Duration, what: &str, cond: impl Fn() -> bool) {
    let t = Instant::now();
    while !cond() {
        assert!(t.elapsed() < limit, "{what}");
        rt::sleep(Duration::from_millis(5)).await;
    }
}

#[test]
fn a_named_check_with_an_override_takes_a_server_down_and_brings_it_back() {
    rt::block_on(async {
        let healthy = Arc::new(AtomicBool::new(false));
        let addr = http_server(healthy.clone());
        // The check: path and expect from `checks`; the server's `use:` sets a short interval,
        // one failure to go down and one success to come back. Its own `every` is an hour, so
        // only the override can make the checks run in time.
        let src = format!(
            "checks:\n  hc: {{path: /health, expect: [{{status: \"200\"}}], every: 1h, timeout: 1s}}\n\
             tcp:\n  - listen: \":5432\"\n    health: off\n    to:\n      - addr: \"{addr}\"\n        check: {{use: hc, every: 20ms, rise: 1, fall: 1}}\n"
        );
        let l = uniproxy_config::from_yaml(&src, "t.yaml").unwrap().tcp.remove(0);
        let b = &l.pool.backends[0];
        let acls = AclSet::new();
        let mut checks = ChecksBuilder::new(&l.pool.health, &l.pool.backend_tls, &acls).unwrap();
        checks.add(b, 1, &mut TlsBuilder::new(None)).unwrap();
        let pool = Pool::with_limits(vec![ServerSpec::of(b, &l.pool.server_socket, Addrs::named(addr.to_string(), vec![addr]), None, Introduction::default())], Algo::RoundRobin);
        rt::spawn(run_checks(pool.clone(), checks.done()));
        let s = pool.servers()[0].clone();

        // The server starts UP; the check gets 503 and takes it down.
        until(Duration::from_secs(5), "the failing check never took the server down", || !s.is_up()).await;
        healthy.store(true, Ordering::SeqCst);
        until(Duration::from_secs(5), "the passing check never brought the server back", || s.is_up()).await;
    });
}
