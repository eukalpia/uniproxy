//! A server's own agent, observe and error-limit, from the configuration, against real
//! listeners: the agent takes one server down and brings it back, and another server keeps the
//! route's checks.

use uniproxy_acl::cond::AclSet;
use uniproxy_core::announce::Introduction;
use std::io::Write;
use std::net::{SocketAddr, TcpListener as StdListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use uniproxy_core::health::{ChecksBuilder, run_checks};
use uniproxy_core::lb::{Addrs, Algo, Pool, ServerSpec};
use uniproxy_core::upstream::TlsBuilder;
use uniproxy_rt as rt;

/// A TCP listener that accepts and holds each connection: a server that is up.
fn accepting() -> SocketAddr {
    let l = StdListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(30));
                drop(s);
            });
        }
    });
    addr
}

/// An agent: each connection gets `up` while `up` is set, `down` otherwise.
fn agent(up: Arc<AtomicBool>) -> SocketAddr {
    let l = StdListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(mut s) = conn else { continue };
            let line: &[u8] = if up.load(Ordering::SeqCst) { b"up\n" } else { b"down\n" };
            let _ = s.write_all(line);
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

/// The pool of the configuration's one tcp listener, checked as the listener says.
fn pool_of(src: &str) -> Arc<Pool> {
    let l = uniproxy_config::from_yaml(src, "t.yaml").unwrap().tcp.remove(0);
    let acls = AclSet::new();
    let mut checks = ChecksBuilder::new(&l.pool.health, &l.pool.backend_tls, &acls).unwrap();
    let mut specs = Vec::new();
    for b in &l.pool.backends {
        checks.add(b, 1, &mut TlsBuilder::new(None)).unwrap();
        let uniproxy_config::model::Address::Ip(addr) = b.addr else { panic!("{b:?}") };
        specs.push(ServerSpec::of(b, &l.pool.server_socket, Addrs::named(addr.to_string(), vec![addr]), None, Introduction::default()));
    }
    let pool = Pool::with_limits(specs, Algo::RoundRobin);
    rt::spawn(run_checks(pool.clone(), checks.done()));
    pool
}

#[test]
fn an_agent_of_one_server_takes_it_down_and_brings_it_back() {
    rt::block_on(async {
        let up = Arc::new(AtomicBool::new(false));
        let agent_addr = agent(up.clone());
        let server = accepting();
        // The route checks every server by connecting. The server's own agent is the only thing
        // that can take it down, and it starts with the agent saying down.
        let src = format!(
            "tcp:\n  - listen: \":5432\"\n    health: {{every: 20ms, timeout: 1s, rise: 1, fall: 1}}\n    to:\n      - addr: \"{server}\"\n        check: {{agent: {{addr: \"{}\", port: {}, inter: 20ms}}}}\n",
            agent_addr.ip(),
            agent_addr.port()
        );
        let pool = pool_of(&src);
        let s = pool.servers()[0].clone();
        until(Duration::from_secs(5), "the agent never took the server down", || !s.is_up()).await;
        up.store(true, Ordering::SeqCst);
        until(Duration::from_secs(5), "the agent never brought the server back", || s.is_up()).await;
    });
}

#[test]
fn a_server_with_no_agent_is_not_moved_by_the_routes_agent() {
    rt::block_on(async {
        let agent_addr = agent(Arc::new(AtomicBool::new(false)));
        let (a, b) = (accepting(), accepting());
        // Both are checked by the route, and the route has an agent that says down. The second
        // server says `agent: off` and stays up.
        let src = format!(
            "tcp:\n  - listen: \":5432\"\n    health: {{every: 20ms, timeout: 1s, rise: 1, fall: 1, agent: {{addr: \"{}\", port: {}, inter: 20ms}}}}\n    to:\n      - addr: \"{a}\"\n      - addr: \"{b}\"\n        check: {{agent: off}}\n",
            agent_addr.ip(),
            agent_addr.port()
        );
        let pool = pool_of(&src);
        let [with_agent, without] = &*pool.servers() else { panic!() };
        let (w, wo) = (with_agent.clone(), without.clone());
        until(Duration::from_secs(5), "the route's agent never took its server down", || !w.is_up()).await;
        // Several rounds later the other server is still up.
        rt::sleep(Duration::from_millis(200)).await;
        assert!(wo.is_up(), "the server that says agent: off is moved by the route's agent");
    });
}

#[test]
fn observe_at_one_server_marks_only_that_server_down_after_its_error_limit() {
    rt::block_on(async {
        let (a, b) = (accepting(), accepting());
        // Checks come once an hour: only the passive errors can change a server in this test.
        let src = format!(
            "tcp:\n  - listen: \":5432\"\n    health: {{every: 1h, timeout: 1s, rise: 1, fall: 1}}\n    to:\n      - addr: \"{a}\"\n        check: {{observe: layer4, error_limit: 2, on_error: mark-down}}\n      - addr: \"{b}\"\n"
        );
        let pool = pool_of(&src);
        let [observed, plain] = &*pool.servers() else { panic!() };
        let observed = observed.clone();
        let plain = plain.clone();
        // Servers start UP, so wait for the checks to be set up, not for the state.
        until(Duration::from_secs(5), "the checks never started", || observed.passive().enabled()).await;
        // Two failed connects in a row reach the error limit: mark-down takes the server down.
        observed.passive().report_connect(false);
        observed.passive().report_connect(false);

        until(Duration::from_secs(5), "observe did not mark the server down", || !observed.is_up()).await;
        assert!(plain.is_up(), "a server without observe is not marked down");
    });
}
