//! `stick` lines of a TCP listener, from the outside: real clients, two servers that say which one
//! they are, and the stick table the rules keep. A client that comes again goes to the server its
//! entry names, and the entry is written with the server that accepted the first connection.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_acl::cond::AclSet;
use uniproxy_config::model::RuleText;
use uniproxy_core::gate::{Gate, Global};
use uniproxy_core::lb::{Addrs, Algo, Pool, Server, ServerSpec};
use uniproxy_core::meter::Meter;
use uniproxy_core::stick::Shared;
use uniproxy_core::tcp::{TcpProxyConfig, serve};
use uniproxy_core::tcp_rules::{StickLines, TcpRules};
use uniproxy_rt::{self as rt, LocalAccept, TcpListener};
use uniproxy_stick::{DataType, Key, KeyType, StickTable, TableOptions, TableSchema, Value};

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// A server that first sends its name (one byte) and then echoes what it gets.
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

/// The table `t`, keyed by client address, which keeps the server of each entry.
fn table() -> Arc<StickTable> {
    let schema = TableSchema {
        name: "t".into(),
        key_type: KeyType::Ip,
        key_len: 0,
        size: 1000,
        expire: Duration::from_secs(60),
        nopurge: false,
        peers: false,
        data: vec![(DataType::ServerId, None)],
        gpc_rate_len: 0,
    };
    Arc::new(StickTable::new(schema, 2).unwrap())
}

/// A pool of servers `(name, address)`, round robin, all of them up.
fn pool_of(servers: &[(&str, SocketAddr)]) -> Arc<Pool> {
    let specs = servers.iter().map(|(name, addr)| ServerSpec::new(Addrs::named(name.to_string(), vec![*addr]))).collect();
    Pool::with_limits(specs, Algo::RoundRobin)
}

fn server_named(pool: &Pool, name: &str) -> Arc<Server> {
    pool.servers().iter().find(|s| s.name() == name).cloned().expect("server")
}

/// The configuration of one listener with `lines` as its stick rules. Compile errors are the
/// test's to see, so they are returned.
fn config(pool: &Pool, t: &Arc<StickTable>, lines: &[&str]) -> Result<TcpProxyConfig, String> {
    let tables = HashMap::from([("t".to_string(), t.clone())]);
    let texts: Vec<RuleText> = lines.iter().map(|l| RuleText { text: l.to_string(), file: "t.yaml".into(), line: 1, col: 1 }).collect();
    let set = AclSet::new().with_tables(["t".to_string()]);
    let servers = pool.servers();
    let stick_lines = StickLines { lines: &texts, tables: &tables, servers: &servers };
    let rules = TcpRules::compile_with(&[], &[], set, (!texts.is_empty()).then_some(stick_lines), None)?;
    Ok(TcpProxyConfig {
        connect_timeout: Duration::from_secs(2),
        queue_timeout: Duration::from_millis(50),
        patience: Duration::from_secs(30).into(),
        retries: 0,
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

/// Connects, reads the name of the server that answers, and ping-pongs one byte: the echo comes
/// only once the connection is through, so the entry is written by then.
fn who(addr: SocketAddr) -> u8 {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut name = [0u8; 1];
    s.read_exact(&mut name).expect("the server's name");
    s.write_all(b"p").unwrap();
    let mut echo = [0u8; 1];
    s.read_exact(&mut echo).expect("the echo");
    assert_eq!(&echo, b"p");
    name[0]
}

/// The server id that the table keeps for the loopback client, if there is an entry.
fn stored(t: &StickTable) -> Option<i32> {
    let entry = t.lookup(&Key::Ip(LOOPBACK)).unwrap()?;
    match entry.get(DataType::ServerId, 0) {
        Some(Value::Sint(id)) => Some(id),
        _ => None,
    }
}

#[test]
fn stick_on_src_keeps_a_client_on_the_server_that_first_answered() {
    let (a, b) = (named_server(b'A'), named_server(b'B'));
    let pool = pool_of(&[("A", a), ("B", b)]);
    let t = table();
    let cfg = config(&pool, &t, &["on src table t"]).unwrap();
    let t2 = t.clone();
    serving(pool, cfg, move |addr| {
        let first = who(addr);
        assert_eq!(first, b'A', "round robin starts with the first server");
        assert_eq!(who(addr), first, "the client comes back to the same server");
        assert_eq!(who(addr), first, "and again");
        assert_eq!(stored(&t2), Some(stick_id_of("A")), "the entry names the server that answered");
    });
}

/// Without a stick line the balancer alternates, so the test above is not passed by accident.
#[test]
fn without_a_stick_line_the_balancer_alternates() {
    let (a, b) = (named_server(b'A'), named_server(b'B'));
    let pool = pool_of(&[("A", a), ("B", b)]);
    let t = table();
    let cfg = config(&pool, &t, &[]).unwrap();
    serving(pool, cfg, move |addr| {
        assert_eq!(who(addr), b'A');
        assert_eq!(who(addr), b'B');
        assert!(stored(&t).is_none(), "nothing is stored without a stick line");
    });
}

/// `stick match` takes the server that the entry names, when that server is up.
#[test]
fn an_entry_that_names_a_server_takes_the_client_there() {
    let (a, b) = (named_server(b'A'), named_server(b'B'));
    let pool = pool_of(&[("A", a), ("B", b)]);
    let t = table();
    t.lookup_or_insert(&Key::Ip(LOOPBACK), 0).unwrap().set(DataType::ServerId, 0, Value::Sint(stick_id_of("B")), 0).unwrap();
    let cfg = config(&pool, &t, &["match src table t"]).unwrap();
    serving(pool, cfg, move |addr| {
        assert_eq!(who(addr), b'B', "round robin would have taken A");
        assert_eq!(who(addr), b'B');
    });
}

/// An entry that names a server which is down gives the client to the balancer, as HAProxy does
/// without `force-persist`.
#[test]
fn an_entry_for_a_down_server_gives_the_client_to_the_balancer() {
    let (a, b) = (named_server(b'A'), named_server(b'B'));
    let pool = pool_of(&[("A", a), ("B", b)]);
    server_named(&pool, "B").set_up(false);
    let t = table();
    t.lookup_or_insert(&Key::Ip(LOOPBACK), 0).unwrap().set(DataType::ServerId, 0, Value::Sint(stick_id_of("B")), 0).unwrap();
    let cfg = config(&pool, &t, &["match src table t"]).unwrap();
    serving(pool, cfg, move |addr| {
        assert_eq!(who(addr), b'A');
    });
}

/// A stick line that cannot be used is an error when the listener is built, with its line.
#[test]
fn a_stick_line_that_cannot_work_is_an_error_at_the_start() {
    let (a, b) = (named_server(b'A'), named_server(b'B'));
    let pool = pool_of(&[("A", a), ("B", b)]);
    let t = table();
    let err = config(&pool, &t, &["store-response src table t"]).unwrap_err();
    assert!(err.contains("store-response"), "{err}");
    let err = config(&pool, &t, &["match src table nope"]).unwrap_err();
    assert!(err.contains("nope"), "{err}");
    let bare = {
        let schema = TableSchema {
            name: "t".into(),
            key_type: KeyType::Ip,
            key_len: 0,
            size: 10,
            expire: Duration::from_secs(60),
            nopurge: false,
            peers: false,
            data: vec![(DataType::ConnCnt, None)],
            gpc_rate_len: 0,
        };
        Arc::new(StickTable::new(schema, 1).unwrap())
    };
    let err = config(&pool, &bare, &["on src table t"]).unwrap_err();
    assert!(err.contains("server_id"), "{err}");
}

/// The stick id of a server is the hash of its name, as the pool gives it.
fn stick_id_of(name: &str) -> i32 {
    let pool = pool_of(&[(name, "127.0.0.1:1".parse().unwrap())]);
    server_named(&pool, name).stick_id()
}

#[test]
fn an_expired_entry_does_not_match_or_get_refreshed_by_stick_match() {
    let (a, b) = (named_server(b'A'), named_server(b'B'));
    let pool = pool_of(&[("A", a), ("B", b)]);
    let schema = TableSchema {
        name: "t".into(),
        key_type: KeyType::Ip,
        key_len: 0,
        size: 100,
        expire: Duration::from_millis(200),
        nopurge: false,
        peers: false,
        data: vec![(DataType::ServerId, None)],
        gpc_rate_len: 0,
    };
    let t = Arc::new(StickTable::new(schema, 1).unwrap());
    let entry = t.lookup_or_insert(&Key::Ip(LOOPBACK), 0).unwrap();
    entry.set(DataType::ServerId, 0, Value::Sint(stick_id_of("B")), 0).unwrap();
    let original_expire = entry.expire_at();
    let cfg = config(&pool, &t, &["match src table t"]).unwrap();
    let t2 = t.clone();
    serving(pool, cfg, move |addr| {
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(who(addr), b'A', "expired stick match entry must fall back to round robin");
        let after_expire = t2.lookup(&Key::Ip(LOOPBACK)).unwrap().map(|e| e.expire_at());
        assert_eq!(after_expire, Some(original_expire), "stick match must not refresh an expired entry");
    });
}

/// `srvkey: addr`: the entry is of the address, whatever the server there is called.
#[test]
fn an_entry_may_name_a_server_by_its_address() {
    let (a, b) = (named_server(b'A'), named_server(b'B'));
    let t = Arc::new(StickTable::new(table().schema().clone(), 2).unwrap().with_options(TableOptions { servers_by_address: true, ..TableOptions::default() }));
    let pool = pool_of(&[("A", a), ("B", b)]);
    pool.servers()[0].set_admin_state(uniproxy_core::lb::AdminState::Maint);
    let cfg = config(&pool, &t, &["on src table t"]).unwrap();
    serving(pool, cfg, move |addr| assert_eq!(who(addr), b'B'));
    assert_eq!(stored(&t), Some(stick_id_of(&b.to_string())), "the address of the server, and not its name");

    // The same servers under other names: another proxy, or this one after a change.
    let pool = pool_of(&[("one", a), ("two", b)]);
    let cfg = config(&pool, &t, &["on src table t"]).unwrap();
    serving(pool, cfg, move |addr| {
        assert_eq!(who(addr), b'B', "round robin would have taken the first");
        assert_eq!(who(addr), b'B');
    });
}
