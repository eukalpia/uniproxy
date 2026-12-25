//! The second and third tracked entries of a connection, and what a stopped listener gives back.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_acl::cond::AclSet;
use uniproxy_config::model::RuleText;
use uniproxy_core::gate::{Gate, Global};
use uniproxy_core::lb::{Algo, Pool, ServerSpec};
use uniproxy_core::meter::Meter;
use uniproxy_core::stick::Shared;
use uniproxy_core::tcp::{TcpProxyConfig, serve};
use uniproxy_core::tcp_rules::TcpRules;
use uniproxy_rt::{self as rt, LocalAccept, TcpListener};
use uniproxy_stick::{DataType, Key, KeyType, StickTable, TableSchema};

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn echo_server() -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            std::thread::spawn(move || {
                let mut got = [0; 64];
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

fn table(name: &str) -> Arc<StickTable> {
    let schema = TableSchema {
        name: name.into(),
        key_type: KeyType::Ip,
        key_len: 0,
        size: 1000,
        expire: Duration::from_secs(60),
        nopurge: false,
        peers: false,
        data: vec![(DataType::ConnCnt, None), (DataType::ConnCur, None)],
        gpc_rate_len: 0,
    };
    Arc::new(StickTable::new(schema, 2).unwrap())
}

fn conn_cur(t: &StickTable) -> u32 {
    t.lookup(&Key::Ip(LOOPBACK)).unwrap().map_or(0, |e| e.conn_cur())
}

fn conn_cnt(t: &StickTable) -> i128 {
    t.lookup(&Key::Ip(LOOPBACK)).unwrap().and_then(|e| e.get(DataType::ConnCnt, 0)).map_or(0, |v| v.as_i128())
}

fn cfg(texts: &[&str], tables: &[&Arc<StickTable>]) -> TcpProxyConfig {
    let rule = |t: &&str| RuleText { text: t.to_string(), file: "t.yaml".into(), line: 1, col: 1 };
    let names: Vec<String> = ["a", "b"].iter().map(|s| s.to_string()).collect();
    let rules = TcpRules::compile(&[], &texts.iter().map(rule).collect::<Vec<_>>(), AclSet::new().with_tables(names)).unwrap().map(Arc::new);
    let map: HashMap<String, Arc<StickTable>> = tables.iter().map(|t| (t.schema().name.clone(), (*t).clone())).collect();
    TcpProxyConfig {
        connect_timeout: Duration::from_secs(2),
        queue_timeout: Duration::from_millis(50),
        patience: Duration::from_secs(30).into(),
        retries: 0,
        abort_on_close: false,
        accept_proxy: false.into(),
        tls: None,
        gate: Gate::new("t", 1000, Global::new(1000)),
        proxy_header_timeout: Duration::from_millis(50),
        rules,
        stick: Some(Shared { tables: Arc::new(map), epoch: Instant::now() }),
    }
}

fn pool_for(server: SocketAddr) -> Arc<Pool> {
    let spec = ServerSpec::new(uniproxy_core::lb::Addrs::named(server.to_string(), vec![server]));
    Pool::with_limits(vec![spec], Algo::RoundRobin)
}

fn ping(s: &mut TcpStream) -> bool {
    s.write_all(b"p").is_ok() && {
        let mut b = [0u8; 1];
        matches!(s.read(&mut b), Ok(1))
    }
}

fn open(addr: SocketAddr) -> TcpStream {
    let s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s
}

#[test]
fn the_second_and_third_entries_count_and_can_be_read_by_a_rule() {
    let (a, b) = (table("a"), table("b"));
    let server = echo_server();
    let c = cfg(&["connection track-sc1 src table a", "connection track-sc2 src table b", "connection reject if { sc2_conn_cur gt 1 }"], &[&a, &b]);
    rt::block_on(async move {
        let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = l.local_addr().unwrap();
        let gate = c.gate.clone();
        rt::spawn(serve(LocalAccept::Own(l), pool_for(server).picker(0), Rc::new(c), Meter::default(), None));
        let client = std::thread::spawn(move || {
            let mut first = open(addr);
            assert!(ping(&mut first), "the first connection is served");
            // (The refusal may be there before `connect` is back.)
            let second = TcpStream::connect(addr).and_then(|mut s| {
                s.set_read_timeout(Some(Duration::from_secs(5)))?;
                s.read(&mut [0u8; 1])
            });
            assert!(matches!(second, Ok(0) | Err(_)), "rule reads sc2_conn_cur of the first: refused");
            drop(first);
        });
        while !client.is_finished() || gate.open() > 0 {
            rt::sleep(Duration::from_millis(2)).await;
        }
        client.join().unwrap();
    });
    assert_eq!(conn_cnt(&a), 2, "track-sc1 counts both connections");
    assert_eq!(conn_cnt(&b), 2, "track-sc2 counts both connections");
    assert_eq!((conn_cur(&a), conn_cur(&b)), (0, 0), "all given back");
}

#[test]
fn a_stopped_listener_gives_back_the_count_of_its_open_connection() {
    let t = table("a");
    let server = echo_server();
    let c = cfg(&["connection track-sc0 src table a"], &[&t]);
    let (tx, rx) = std::sync::mpsc::channel::<TcpStream>();
    let t2 = t.clone();
    rt::block_on(async move {
        let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = l.local_addr().unwrap();
        rt::spawn(serve(LocalAccept::Own(l), pool_for(server).picker(0), Rc::new(c), Meter::default(), None));
        let client = std::thread::spawn(move || {
            let mut held = open(addr);
            assert!(ping(&mut held), "served while the listener runs");
            tx.send(held).unwrap();
        });
        while !client.is_finished() {
            rt::sleep(Duration::from_millis(2)).await;
        }
        client.join().unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        while conn_cur(&t2) == 0 {
            assert!(Instant::now() < until, "tracked");
            rt::sleep(Duration::from_millis(2)).await;
        }
        assert_eq!(conn_cur(&t2), 1);
        // Returning stops the runtime: the listener and the connection it serves stop with it.
    });
    let held = rx.recv().unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    while conn_cur(&t) != 0 && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(conn_cur(&t), 0, "the stopped listener gives back conn_cur");
    drop(held);
}
