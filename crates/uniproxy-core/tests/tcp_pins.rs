//! `use_server`, `force_persist`, `option persist` and `option redispatch` on a TCP listener, from
//! the outside: real clients, servers that say which one they are, and the pins of the listener.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_acl::cond::AclSet;
use uniproxy_core::gate::{Gate, Global};
use uniproxy_core::lb::{Addrs, Algo, Pool, Server, ServerSpec};
use uniproxy_core::meter::Meter;
use uniproxy_core::stick::Shared;
use uniproxy_core::tcp::{TcpProxyConfig, serve};
use uniproxy_core::lb::redispatch_due;
use uniproxy_core::tcp_rules::{PinLines, TcpRules};
use uniproxy_rt::{self as rt, LocalAccept, TcpListener};

/// A server that first sends its name (one byte), then echoes what it gets.
fn named_server(name: u8) -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            std::thread::spawn(move || {
                if s.write_all(&[name]).is_err() {
                    return;
                }
                let mut got = [0; 4096];
                while let Ok(n @ 1..) = s.read(&mut got) {
                    if s.write_all(&got[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

/// A pool of servers `(name, address)`, round robin, all up.
fn pool_of(servers: &[(&str, SocketAddr)]) -> Arc<Pool> {
    let specs = servers.iter().map(|(name, addr)| ServerSpec::new(Addrs::named(name.to_string(), vec![*addr]))).collect();
    Pool::with_limits(specs, Algo::RoundRobin)
}

fn server_named(pool: &Pool, name: &str) -> Arc<Server> {
    pool.servers().iter().find(|s| s.name() == name).cloned().expect("server")
}

/// The configuration of a listener on `pool` with the pins `use_server` (name, condition) and
/// `force_persist` and `persist`, `redispatch`.
fn config(pool: &Pool, use_server: &[(&str, Option<&str>)], force_persist: &[String], persist: bool, redispatch: Option<i32>) -> Result<TcpProxyConfig, String> {
    let tables: HashMap<String, Arc<uniproxy_stick::StickTable>> = HashMap::new();
    let set = AclSet::new();
    let hash = uniproxy_config::model::HashConfig::default();
    let servers = pool.servers();
    let named = servers.iter().map(|s| (s.name().to_string(), s.clone())).collect();
    let lines = PinLines { persist_rdp: None, servers: &servers, use_server: use_server.to_vec(), named, force_persist, persist, redispatch, balance: &uniproxy_config::model::Balance::RoundRobin, hash: &hash };
    let rules = TcpRules::compile_with(&[], &[], set, None, Some(lines))?;
    Ok(TcpProxyConfig {
        connect_timeout: Duration::from_secs(2),
        queue_timeout: Duration::from_millis(200),
        patience: Duration::from_secs(30).into(),
        retries: 1,
        abort_on_close: false,
        accept_proxy: false.into(),
        tls: None,
        gate: Gate::new("t", 1000, Global::new(1000)),
        proxy_header_timeout: Duration::from_millis(50),
        rules: rules.map(Arc::new),
        stick: Some(Shared { tables: Arc::new(tables), epoch: Instant::now() }),
    })
}

/// Serves one listener on `pool` with `cfg`, while `client` runs on a thread with its address.
fn serving(pool: Arc<Pool>, cfg: TcpProxyConfig, client: impl FnOnce(SocketAddr) + Send + 'static) {
    rt::block_on(async move {
        let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = l.local_addr().unwrap();
        let gate = cfg.gate.clone();
        rt::spawn(serve(LocalAccept::Own(l), pool.picker(0), Rc::new(cfg), Meter::default(), None));
        let client = std::thread::spawn(move || client(addr));
        while !client.is_finished() || gate.open() > 0 {
            rt::sleep(Duration::from_millis(2)).await;
        }
        client.join().unwrap();
    });
}

/// Connects, reads the server's name, and ping-pongs one byte so that the connection is through.
fn who(addr: SocketAddr) -> u8 {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut name = [0u8; 1];
    s.read_exact(&mut name).expect("the server's name");
    s.write_all(b"p").unwrap();
    let mut echo = [0u8; 1];
    s.read_exact(&mut echo).expect("the echo");
    name[0]
}

#[test]
fn use_server_takes_the_connections_to_the_named_server() {
    let (a, b) = (named_server(b'A'), named_server(b'B'));
    let pool = pool_of(&[("A", a), ("B", b)]);
    let cfg = config(&pool, &[("B", None)], &[], false, None).unwrap();
    serving(pool, cfg, |addr| {
        assert_eq!(who(addr), b'B', "round robin would have taken A");
        assert_eq!(who(addr), b'B');
    });
}

#[test]
fn without_use_server_the_balancer_alternates() {
    let (a, b) = (named_server(b'A'), named_server(b'B'));
    let pool = pool_of(&[("A", a), ("B", b)]);
    let cfg = config(&pool, &[], &[], false, None).unwrap();
    serving(pool, cfg, |addr| {
        assert_eq!(who(addr), b'A');
        assert_eq!(who(addr), b'B');
    });
}

/// A rule whose condition is false is skipped: the balancer decides.
#[test]
fn a_use_server_whose_condition_is_false_is_skipped() {
    let (a, b) = (named_server(b'A'), named_server(b'B'));
    let pool = pool_of(&[("A", a), ("B", b)]);
    let cfg = config(&pool, &[("B", Some("if { src 10.9.9.9 }"))], &[], false, None).unwrap_or_else(|e| panic!("{e}"));
    serving(pool, cfg, |addr| {
        assert_eq!(who(addr), b'A');
        assert_eq!(who(addr), b'B');
    });
}

/// A server that is down is not taken unless `option persist` says so.
#[test]
fn a_down_server_is_taken_only_with_option_persist() {
    let (a, b) = (named_server(b'A'), named_server(b'B'));
    let pool = pool_of(&[("A", a), ("B", b)]);
    server_named(&pool, "B").set_up(false);
    let cfg = config(&pool, &[("B", None)], &[], false, None).unwrap();
    serving(pool, cfg, |addr| assert_eq!(who(addr), b'A', "B is down: the balancer's"));

    let (a, b) = (named_server(b'A'), named_server(b'B'));
    let pool = pool_of(&[("A", a), ("B", b)]);
    server_named(&pool, "B").set_up(false);
    let cfg = config(&pool, &[("B", None)], &[], true, None).unwrap();
    serving(pool, cfg, |addr| assert_eq!(who(addr), b'B', "option persist takes it anyway"));
}

/// `force_persist if ...` takes a down server only while its condition holds.
#[test]
fn force_persist_takes_a_down_server_while_its_condition_holds() {
    let (a, b) = (named_server(b'A'), named_server(b'B'));
    let pool = pool_of(&[("A", a), ("B", b)]);
    server_named(&pool, "B").set_up(false);
    let cfg = config(&pool, &[("B", None)], &["if { src 127.0.0.1 }".to_string()], false, None).unwrap();
    serving(pool, cfg, |addr| assert_eq!(who(addr), b'B'));

    let (a, b) = (named_server(b'A'), named_server(b'B'));
    let pool = pool_of(&[("A", a), ("B", b)]);
    server_named(&pool, "B").set_up(false);
    let cfg = config(&pool, &[("B", None)], &["if { src 10.9.9.9 }".to_string()], false, None).unwrap();
    serving(pool, cfg, |addr| assert_eq!(who(addr), b'A'));
}

/// The turns of `option redispatch` follow the rule of HTTP: every n-th, or counted from the last retry.
#[test]
fn a_redispatch_turn_of_the_retries_is_counted_as_option_redispatch_says() {
    assert!(!redispatch_due(0, 1, 3));
    assert!(redispatch_due(1, 1, 3));
    assert!(!redispatch_due(2, 1, 3));
    assert!(redispatch_due(2, 2, 3));
    // Negative: counted from the last retry (-1: the last one).
    assert!(redispatch_due(-1, 3, 3));
    assert!(!redispatch_due(-1, 2, 3));
}

/// A pinned server that is full is queued for, and the client is not sent to another server.
#[test]
fn a_full_pinned_server_is_queued_for_and_the_client_is_not_sent_elsewhere() {
    let (a, b) = (named_server(b'A'), named_server(b'B'));
    let mut full_b = ServerSpec::new(Addrs::named("B".to_string(), vec![b]));
    full_b.max_connections = Some(1);
    let specs = vec![ServerSpec::new(Addrs::named("A".to_string(), vec![a])), full_b];
    let pool = Pool::with_limits(specs, Algo::RoundRobin);
    let mut cfg = config(&pool, &[("B", None)], &[], false, None).unwrap();
    cfg.queue_timeout = Duration::from_secs(30);
    serving(pool, cfg, |addr| {
        let mut held = TcpStream::connect(addr).unwrap();
        held.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut tag = [0u8; 1];
        held.read_exact(&mut tag).unwrap();
        assert_eq!(tag[0], b'B');
        let waiter = std::thread::spawn(move || who(addr));
        std::thread::sleep(Duration::from_millis(100));
        // (Who has not waited says whom it got instead.)
        if waiter.is_finished() {
            panic!("the second client has to wait for B, and got {:?}", waiter.join().map(char::from));
        }
        drop(held);
        assert_eq!(waiter.join().unwrap(), b'B', "and then it is B, not A");
    });
}

/// Nor does it get another server when it has waited for too long: the connection ends, as in HAProxy.
#[test]
fn who_waits_too_long_for_a_full_pinned_server_gets_no_other_one() {
    let (a, b) = (named_server(b'A'), named_server(b'B'));
    let mut full_b = ServerSpec::new(Addrs::named("B".to_string(), vec![b]));
    full_b.max_connections = Some(1);
    let specs = vec![ServerSpec::new(Addrs::named("A".to_string(), vec![a])), full_b];
    let pool = Pool::with_limits(specs, Algo::RoundRobin);
    let cfg = config(&pool, &[("B", None)], &[], false, None).unwrap();
    serving(pool, cfg, |addr| {
        let mut tag = [0u8; 1];
        let mut held = TcpStream::connect(addr).unwrap();
        held.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        held.read_exact(&mut tag).unwrap();
        assert_eq!(tag[0], b'B');
        let mut second = TcpStream::connect(addr).unwrap();
        second.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        // An end or a reset, but not a time limit of this test.
        let got = second.read(&mut tag).map_err(|e| e.kind());
        assert!(matches!(got, Ok(0) | Err(std::io::ErrorKind::ConnectionReset)), "{got:?} {tag:?}");
    });
}

/// A condition that does not compile is an error when the listener is built.
#[test]
fn a_bad_condition_of_use_server_is_an_error_at_the_start() {
    let (a, b) = (named_server(b'A'), named_server(b'B'));
    let pool = pool_of(&[("A", a), ("B", b)]);
    let err = config(&pool, &[("B", Some("if { no_such_acl_xyz }"))], &[], false, None).expect_err("error");
    assert!(err.contains("no_such_acl_xyz") || err.contains("условие"), "{err}");
}

/// The interval counts from the first retry or from the last one, as HAProxy's `redispatch` does.
#[test]
fn redispatch_interval_counts_from_either_end() {
    let due = |n| (1..=4).filter(|&k| redispatch_due(n, k, 4)).collect::<Vec<u32>>();
    assert_eq!(due(1), [1, 2, 3, 4]);
    assert_eq!(due(2), [2, 4]);
    assert_eq!(due(-1), [4]);
    assert_eq!(due(-2), [3]);
    assert!(due(0).is_empty());
    assert!(due(-9).is_empty());
}

/// A format may name the server. Who names nobody goes on to the next rule, then to the balancer.
#[test]
fn a_format_names_the_server_of_a_connection() {
    let (a, b) = (named_server(b'A'), named_server(b'B'));
    let pool = pool_of(&[("A", a), ("127.0.0.1", b)]);
    let rules = [("%[str(nobody)]", None), ("%[src]", Some("if { src 127.0.0.1 }"))];
    let cfg = config(&pool, &rules, &[], false, None).unwrap_or_else(|e| panic!("{e}"));
    serving(pool, cfg, |addr| {
        assert_eq!(who(addr), b'B');
        assert_eq!(who(addr), b'B');
    });
    let pool = pool_of(&[("A", a), ("B", b)]);
    assert!(config(&pool, &[("%[no_such_fetch]", None)], &[], false, None).is_err());
    assert!(config(&pool, &[("C", None)], &[], false, None).is_err());
}

/// `tcp-request content set-priority-class`: a connection from which it asks so is served before one that has
/// waited longer, both for a pinned server and for any.
#[test]
fn a_content_rule_puts_a_connection_before_others_in_the_queue() {
    for pinned in [false, true] {
        let mut spec = ServerSpec::new(Addrs::named("A".to_string(), vec![named_server(b'A')]));
        spec.max_connections = Some(1);
        let pool = Pool::with_limits(vec![spec], Algo::RoundRobin);
        let mut cfg = config(&pool, &[("A", None)], &[], false, None).unwrap();
        cfg.queue_timeout = Duration::from_secs(30);
        let line = |text: &str| uniproxy_config::model::RuleText { text: text.into(), file: "t.yaml".into(), line: 1, col: 1 };
        let lines = ["inspect-delay 5s", "content set-priority-class req.payload(0,1),hex2i,sub(5)"].map(line);
        let servers = pool.servers();
        let named = servers.iter().map(|s| (s.name().to_string(), s.clone())).collect();
        let use_server = if pinned { vec![("A", None)] } else { Vec::new() };
        let hash = uniproxy_config::model::HashConfig::default();
        let pins = PinLines { persist_rdp: None, servers: &servers, use_server, named, force_persist: &[], persist: false, redispatch: None, balance: &uniproxy_config::model::Balance::RoundRobin, hash: &hash };
        cfg.rules = TcpRules::compile_with(&[], &lines, AclSet::new(), None, Some(pins)).unwrap().map(Arc::new);
        serving(pool, cfg, move |addr| {
            // Each says its class first, which is a digit and stands for that number less five.
            let asks = move |class: u8| {
                let mut s = TcpStream::connect(addr).unwrap();
                s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
                s.write_all(&[class]).unwrap();
                s
            };
            let named = |s: &mut TcpStream| s.read_exact(&mut [0; 2]).unwrap();
            let mut held = asks(b'5');
            named(&mut held);
            let order = Arc::new(std::sync::Mutex::new(Vec::new()));
            let clients: Vec<_> = [b'7', b'5', b'2']
                .into_iter()
                .map(|class| {
                    let (mut s, order) = (asks(class), order.clone());
                    std::thread::sleep(Duration::from_millis(50));
                    std::thread::spawn(move || {
                        s.read_exact(&mut [0; 2]).unwrap();
                        order.lock().unwrap().push(class);
                    })
                })
                .collect();
            drop(held);
            clients.into_iter().for_each(|c| c.join().unwrap());
            assert_eq!(*order.lock().unwrap(), [b'2', b'5', b'7'], "pinned: {pinned}");
        });
    }
}
