//! Where a health check connects: its own port or address, the PROXY header it gets, and what
//! `log-health-checks` tells the operator.

use uniproxy_acl::cond::AclSet;
use uniproxy_core::announce::Introduction;
use crate::support::check_all;

use std::io::Read;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpListener as StdListener};
use std::sync::Arc;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use uniproxy_config::model::{Address, HealthCheck, InitState};
use uniproxy_core::health::{CheckParams, ChecksBuilder, run_checks};
use uniproxy_core::lb::{Addrs, Algo, Pool, ServerSpec};
use uniproxy_core::tcp::SendProxy;
use uniproxy_core::upstream::TlsBuilder;
use uniproxy_rt as rt;

/// A TCP check that starts DOWN and needs one good connect to come up, every 20 ms.
fn check(port: Option<u16>, addr: Option<IpAddr>, log_checks: bool) -> CheckParams {
    build(port, addr, None, log_checks)
}

/// [`check`] with the route's `send_proxy`.
fn check_with(port: Option<u16>, addr: Option<IpAddr>, send_proxy: Option<bool>) -> CheckParams {
    build(port, addr, send_proxy, false)
}

fn build(port: Option<u16>, addr: Option<IpAddr>, send_proxy: Option<bool>, log_checks: bool) -> CheckParams {
    let h = HealthCheck {
        port,
        addr,
        send_proxy,
        rise: 1,
        fall: 1,
        every: Duration::from_millis(20),
        timeout: Duration::from_millis(500),
        init_state: InitState::FullyDown,
        log_checks,
        ..HealthCheck::tcp()
    };
    CheckParams::compile(&h, &AclSet::new()).unwrap()
}

/// An address where nothing listens: the system gives port 1 to nobody, not to a test that runs at
/// the same time either.
fn closed() -> SocketAddr {
    ([127, 0, 0, 1], 1).into()
}

/// Every connection to `l` is read to its end on a thread; the first `n` of them are returned.
fn record(l: StdListener, n: usize) -> Receiver<Vec<u8>> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for _ in 0..n {
            let Ok((mut s, _)) = l.accept() else { return };
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut got = Vec::new();
            let _ = s.read_to_end(&mut got);
            let _ = tx.send(got);
        }
    });
    rx
}

/// Accepts connections on `l` forever and does nothing with them.
fn answer_forever(l: StdListener) {
    std::thread::spawn(move || loop {
        if l.accept().is_err() {
            return;
        }
    });
}

fn pool_of(addr: SocketAddr, send_proxy: SendProxy) -> Arc<Pool> {
    let spec = ServerSpec { send_proxy: send_proxy.into(), ..ServerSpec::new(Addrs::named("app", vec![addr])) };
    Pool::with_limits(vec![spec], Algo::RoundRobin)
}

/// What the recorder got, waiting for it while the runtime runs the check.
async fn next(rx: &Receiver<Vec<u8>>) -> Vec<u8> {
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(3) {
        if let Ok(v) = rx.try_recv() {
            return v;
        }
        rt::sleep(Duration::from_millis(5)).await;
    }
    panic!("no connection to the check port");
}

async fn wait_up(pool: &Pool, limit: Duration) -> bool {
    let t = Instant::now();
    while t.elapsed() < limit {
        if pool.servers()[0].is_up() {
            return true;
        }
        rt::sleep(Duration::from_millis(5)).await;
    }
    false
}

#[test]
fn a_check_port_is_dialled_and_the_server_port_is_not() {
    rt::block_on(async {
        // The server's own port is dead; only the check port answers.
        let l = StdListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        answer_forever(l);
        let pool = pool_of(closed(), SendProxy::Off);
        rt::spawn(check_all(&pool, check(Some(port), None, false)));
        assert!(wait_up(&pool, Duration::from_secs(3)).await, "the check to the check port must pass");
    });
}

#[test]
fn a_check_addr_is_dialled_with_the_server_port() {
    rt::block_on(async {
        // The server's address is dead; the check goes to the IPv6 loopback on the same port.
        let server = StdListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        drop(server);
        let other = StdListener::bind(("::1", port)).unwrap();
        answer_forever(other);
        let pool = pool_of(SocketAddr::from(([127, 0, 0, 1], port)), SendProxy::Off);
        rt::spawn(check_all(&pool, check(None, Some(IpAddr::V6(Ipv6Addr::LOCALHOST)), false)));
        assert!(wait_up(&pool, Duration::from_secs(3)).await, "the check must go to the given address");
    });
}

#[test]
fn a_moved_check_has_no_proxy_header_unless_the_route_says_so() {
    rt::block_on(async {
        let plain = StdListener::bind("127.0.0.1:0").unwrap();
        let port = plain.local_addr().unwrap().port();
        let got = record(plain, 1);
        // The server itself has send-proxy; a check that goes elsewhere does not inherit it.
        let pool = pool_of(closed(), SendProxy::V1);
        let mut params = check(Some(port), None, false);
        params.send_proxy = None;
        rt::spawn(check_all(&pool, params));
        let bytes = next(&got).await;
        assert!(bytes.is_empty(), "no header on a moved check: {bytes:?}");
    });
}

#[test]
fn a_route_send_proxy_puts_a_local_header_on_a_moved_check() {
    rt::block_on(async {
        let plain = StdListener::bind("127.0.0.1:0").unwrap();
        let port = plain.local_addr().unwrap().port();
        let got = record(plain, 1);
        let pool = pool_of(closed(), SendProxy::Off);
        rt::spawn(check_all(&pool, check_with(Some(port), None, Some(true))));
        assert_eq!(next(&got).await, b"PROXY UNKNOWN\r\n");
    });
}

#[test]
fn a_check_to_the_server_address_inherits_its_proxy_header() {
    rt::block_on(async {
        let own = StdListener::bind("127.0.0.1:0").unwrap();
        let addr = own.local_addr().unwrap();
        let got = record(own, 1);
        let pool = pool_of(addr, SendProxy::V1);
        rt::spawn(check_all(&pool, check(None, None, false)));
        // A check has no client, so the header is LOCAL.
        assert_eq!(next(&got).await, b"PROXY UNKNOWN\r\n");
    });
}

#[test]
fn log_health_checks_tells_each_failure_and_the_state_change() {
    let (up, lines) = uniproxy_rt::note::capture(|| {
        rt::block_on(async {
            let pool = pool_of(closed(), SendProxy::Off);
            rt::spawn(check_all(&pool, check(None, None, true)));
            // Dead server: the checks fail, the server goes down, and that is logged.
            let t = Instant::now();
            while t.elapsed() < Duration::from_millis(300) {
                rt::sleep(Duration::from_millis(10)).await;
            }
            pool.servers()[0].is_up()
        })
    });
    assert!(!up);
    let failed: Vec<&String> = lines.iter().filter(|l| l.contains("Health check for server") && l.contains("failed, reason: Layer4")).collect();
    assert_eq!(failed.len(), 1, "one line for the repeated reason: {lines:?}");
    assert!(failed[0].ends_with("status: 0/1 DOWN\n"), "{lines:?}");
}

#[test]
fn without_log_health_checks_a_failure_is_not_told_as_a_check_line() {
    let (_, lines) = uniproxy_rt::note::capture(|| {
        rt::block_on(async {
            let pool = pool_of(closed(), SendProxy::Off);
            rt::spawn(check_all(&pool, check(None, None, false)));
            let t = Instant::now();
            while t.elapsed() < Duration::from_millis(200) {
                rt::sleep(Duration::from_millis(10)).await;
            }
        })
    });
    assert!(lines.iter().all(|l| !l.contains("Health check for server")), "{lines:?}");
}

/// `check: off` at one server, and other times at another.
#[test]
fn each_server_is_checked_in_its_own_way() {
    rt::block_on(async {
        let src = format!(
            "tcp:\n  - listen: \":5432\"\n    health: {{ every: 1h, timeout: 1s, fall: 1 }}\n    to:\n      - {{ addr: \"{}\", check: off }}\n      - {{ addr: \"{}\", check: {{ every: 10ms }} }}\n",
            closed(),
            SocketAddr::new(closed().ip(), 2)
        );
        let l = uniproxy_config::from_yaml(&src, "t.yaml").unwrap().tcp.remove(0);
        let acls = AclSet::new();
        let mut checks = ChecksBuilder::new(&l.pool.health, &l.pool.backend_tls, &acls).unwrap();
        let mut specs = Vec::new();
        for b in &l.pool.backends {
            let Address::Ip(addr) = b.addr else { panic!("{b:?}") };
            checks.add(b, 1, &mut TlsBuilder::new(None)).unwrap();
            specs.push(ServerSpec::of(b, &l.pool.server_socket, Addrs::named(addr.to_string(), vec![addr]), None, Introduction::default()));
        }
        let pool = Pool::with_limits(specs, Algo::RoundRobin);
        rt::spawn(run_checks(pool.clone(), checks.done()));
        let [unchecked, checked] = &*pool.servers() else { panic!() };
        let t = Instant::now();
        while checked.is_up() && t.elapsed() < Duration::from_secs(5) {
            rt::sleep(Duration::from_millis(5)).await;
        }
        assert!(!checked.is_up() && checked.check_layer().is_some());
        assert!(unchecked.is_up() && unchecked.check_layer().is_none(), "nobody looks at it");
    });
}

/// Where the name for TLS comes with each request, a check has only its own: that of `health.sni`
/// or the `Host` that it sends. A check without one could not look at the certificate.
#[test]
fn a_check_goes_by_the_host_it_sends_when_names_come_with_requests() {
    let of = |addr: &str, tls: &str, health: &str| {
        let src = format!("sites:\n  a.test:\n    to: {{ addr: \"{addr}\", tls: true }}\n    backend_tls: {{ sni: \"%[req.hdr(host)]\"{tls} }}\n    health: {health}\n");
        let mut config = uniproxy_config::from_yaml(&src, "t.yaml").unwrap_or_else(|e| panic!("{src}\n{e:?}"));
        let uniproxy_config::model::Action::Proxy(p) = config.sites.remove(0).routes.remove(0).action else { panic!() };
        let acls = AclSet::new();
        let mut checks = ChecksBuilder::new(&p.health, &p.backend_tls, &acls)?;
        checks.add(&p.backends[0], 1, &mut TlsBuilder::new(None))?;
        Ok::<_, String>(checks.done().of(0).and_then(|c| c.sni.clone()))
    };
    let named = |name: &str| Ok(Some(name.to_string()));
    let ip = "10.0.0.1:443";
    assert_eq!(of(ip, "", "{ path: /, host: \"A.Example:8443\" }"), named("a.example"));
    assert_eq!(of(ip, "", "{ path: /, host: a.example, sni: b.example }"), named("b.example"));
    // The name in its address, no certificate to check, another name to check it for, no TLS.
    assert_eq!(of("app.example:443", "", "{ path: / }"), Ok(None));
    assert_eq!(of(ip, ", verify: false", "{ path: / }"), Ok(None));
    assert_eq!(of(ip, ", verify_host: c.example", "{ path: / }"), Ok(None));
    assert_eq!(of(ip, "", "{ path: /, tls: false }"), Ok(None));
    for health in ["{ path: / }", "{ path: /, host: \"%[env(X)]\" }"] {
        let e = of(ip, "", health).unwrap_err();
        assert!(e.contains("health.sni") && e.contains(ip), "{e}");
    }
}
