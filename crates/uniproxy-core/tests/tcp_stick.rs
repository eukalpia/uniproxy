//! Stick tables on a TCP listener, from the outside: a real client and a real echo server. The
//! table is read through the same `StickTable` the rules use, so what the test sees is what the
//! rules see.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_config::model::RuleText;
use uniproxy_core::gate::{Gate, Global};
use uniproxy_core::lb::{Algo, Pool, ServerSpec};
use uniproxy_core::meter::Meter;
use uniproxy_core::stick::Shared;
use uniproxy_core::tcp::{TcpProxyConfig, serve};
use uniproxy_core::tcp_rules::TcpRules;
use uniproxy_acl::cond::AclSet;
use uniproxy_rt::{self as rt, LocalAccept, TcpListener};
use uniproxy_stick::{DataType, Key, KeyType, StickTable, TableSchema};

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// A server that echoes what it gets.
fn echo_server() -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            std::thread::spawn(move || {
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

/// A table `t` by client address, storing what the tests read.
fn table() -> Arc<StickTable> {
    let schema = TableSchema {
        name: "t".into(),
        key_type: KeyType::Ip,
        key_len: 0,
        size: 1000,
        expire: Duration::from_secs(60),
        nopurge: false,
        peers: false,
        data: vec![
            (DataType::ConnCnt, None),
            (DataType::ConnRate, Some(10_000)),
            (DataType::ConnCur, None),
            (DataType::SessCnt, None),
            (DataType::BytesInCnt, None),
            (DataType::BytesOutCnt, None),
            (DataType::Gpc0, None),
        ],
        gpc_rate_len: 0,
    };
    Arc::new(StickTable::new(schema, 2).unwrap())
}

/// The table's values for the client address, `(conn_cur, conn_cnt, bytes_in, bytes_out)`.
fn seen(t: &StickTable) -> (u32, u64, u64, u64) {
    let now = 0;
    match t.lookup(&Key::Ip(LOOPBACK)).unwrap() {
        None => (0, 0, 0, 0),
        Some(e) => {
            let get = |ty| e.get(ty, now).map_or(0, |v| v.as_i128() as u64);
            (e.conn_cur(), get(DataType::ConnCnt), get(DataType::BytesInCnt), get(DataType::BytesOutCnt))
        }
    }
}

/// Waits until `cond` holds for the table, or fails after five seconds.
fn wait_for(t: &StickTable, what: &str, cond: impl Fn((u32, u64, u64, u64)) -> bool) {
    let until = Instant::now() + Duration::from_secs(5);
    while !cond(seen(t)) {
        assert!(Instant::now() < until, "{what}: the table says {:?}", seen(t));
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn rules(texts: &[&str]) -> Arc<TcpRules> {
    let rule = |t: &&str| RuleText { text: t.to_string(), file: "t.yaml".into(), line: 1, col: 1 };
    let set = AclSet::new().with_tables(["t".to_string()]);
    Arc::new(TcpRules::compile(&[], &texts.iter().map(rule).collect::<Vec<_>>(), set).unwrap().expect("rules"))
}

fn cfg(rules: Arc<TcpRules>, t: &Arc<StickTable>) -> TcpProxyConfig {
    let tables = HashMap::from([("t".to_string(), t.clone())]);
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
        rules: Some(rules),
        stick: Some(Shared { tables: Arc::new(tables), epoch: Instant::now() }),
    }
}

/// Serves one listener with `cfg`, while `client` runs on a thread with the listener's address.
fn serving(server: SocketAddr, cfg: TcpProxyConfig, client: impl FnOnce(SocketAddr) + Send + 'static) {
    rt::block_on(async move {
        let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = l.local_addr().unwrap();
        let spec = ServerSpec::new(uniproxy_core::lb::Addrs::named(server.to_string(), vec![server]));
        let pool = Pool::with_limits(vec![spec], Algo::RoundRobin);
        let gate = cfg.gate.clone();
        rt::spawn(serve(LocalAccept::Own(l), pool.picker(0), Rc::new(cfg), Meter::default(), None));
        let client = std::thread::spawn(move || client(addr));
        while !client.is_finished() || gate.open() > 0 {
            rt::sleep(Duration::from_millis(2)).await;
        }
        client.join().unwrap();
    });
}

/// Sends a byte and expects it back: the connection is served.
fn ping(s: &mut TcpStream) -> bool {
    s.write_all(b"p").is_ok() && {
        let mut b = [0u8; 1];
        matches!(s.read(&mut b), Ok(1))
    }
}

/// Whether the listener has closed `s` (a reject shows as end of file).
fn closed(s: &mut TcpStream) -> bool {
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    matches!(s.read(&mut [0u8; 1]), Ok(0) | Err(_))
}

fn open(addr: SocketAddr) -> TcpStream {
    let s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s
}

#[test]
fn a_limit_of_open_connections_per_source_lets_the_third_in_after_one_leaves() {
    let t = table();
    let r = rules(&["connection track-sc0 src table t", "connection reject if { sc0_conn_cur gt 2 }"]);
    let t2 = t.clone();
    serving(echo_server(), cfg(r, &t), move |addr| {
        let mut c1 = open(addr);
        let mut c2 = open(addr);
        assert!(ping(&mut c1) && ping(&mut c2), "two connections are served");
        let mut c3 = open(addr);
        assert!(closed(&mut c3), "the third is refused while two are open");
        drop(c1);
        // Only the second is left: the refused third must not be counted any more either.
        wait_for(&t2, "one left", |(cur, ..)| cur == 1);
        let mut c4 = open(addr);
        assert!(ping(&mut c4), "after one left, a new connection is served");
        let (cur, cnt, ..) = seen(&t2);
        assert_eq!(cur, 2, "the refused one gives back its count");
        assert_eq!(cnt, 4, "every accepted connection counts: 1, 2, the refused 3, and 4");
    });
}

#[test]
fn a_client_is_counted_once_however_a_rule_or_a_header_writes_its_address() {
    let t = table();
    let r = rules(&[
        "connection set-src str(\"::ffff:127.0.0.1\")",
        "connection track-sc0 src table t",
        "session reject if { src_conn_cnt(t) gt 2 }",
    ]);
    let t2 = t.clone();
    serving(echo_server(), cfg(r, &t), move |addr| {
        let served: Vec<bool> = (0..3).map(|_| ping(&mut open(addr))).collect();
        assert_eq!(served, [true, true, false], "the third is over the limit");
        wait_for(&t2, "all left", |(cur, cnt, ..)| cur == 0 && cnt == 3);
    });

    let t = table();
    let r = rules(&["session track-sc0 src table t"]);
    let t2 = t.clone();
    let behind_a_proxy = TcpProxyConfig { accept_proxy: true.into(), proxy_header_timeout: Duration::from_secs(5), ..cfg(r, &t) };
    serving(echo_server(), behind_a_proxy, move |addr| {
        for src in ["TCP4 127.0.0.1 127.0.0.2", "TCP6 ::ffff:127.0.0.1 ::ffff:127.0.0.2"] {
            let mut c = open(addr);
            c.write_all(format!("PROXY {src} 1000 80\r\n").as_bytes()).unwrap();
            assert!(ping(&mut c));
        }
        wait_for(&t2, "both are one client", |(cur, cnt, ..)| cur == 0 && cnt == 2);
    });
}

#[test]
fn a_rate_limit_refuses_the_connection_that_goes_over_it() {
    let t = table();
    let r = rules(&["connection track-sc0 src table t", "connection reject if { sc0_conn_rate gt 3 }"]);
    let t2 = t.clone();
    serving(echo_server(), cfg(r, &t), move |addr| {
        let served: Vec<bool> = (0..4)
            .map(|_| {
                let mut c = open(addr);
                ping(&mut c)
            })
            .collect();
        assert_eq!(served, vec![true, true, true, false], "the fourth in the period is over the rate of 3");
        wait_for(&t2, "all left", |(cur, ..)| cur == 0);
    });
}

#[test]
fn bytes_both_ways_are_counted_while_the_connection_runs() {
    let t = table();
    let r = rules(&["connection track-sc0 src table t"]);
    let t2 = t.clone();
    serving(echo_server(), cfg(r, &t), move |addr| {
        let mut c = open(addr);
        let payload = vec![b'x'; 1000];
        c.write_all(&payload).unwrap();
        let mut back = vec![0u8; 1000];
        c.read_exact(&mut back).unwrap();
        // Still open: the bytes already moved are in the table now.
        wait_for(&t2, "bytes while open", |(_, _, bin, bout)| bin == 1000 && bout == 1000);
        assert_eq!(seen(&t2).0, 1, "the connection is still tracked");
        drop(c);
        wait_for(&t2, "closed", |(cur, ..)| cur == 0);
        let (_, _, bin, bout) = seen(&t2);
        assert_eq!((bin, bout), (1000, 1000), "bytes are not counted twice at the end");
    });
}

#[test]
fn a_counter_set_in_session_is_read_in_content() {
    let t = table();
    let r = rules(&[
        "session track-sc0 src table t",
        "session sc-inc-gpc0(0)",
        "content reject if { sc0_get_gpc0 ge 2 }",
    ]);
    serving(echo_server(), cfg(r, &t), move |addr| {
        // Each connection adds 1 to gpc0 in `session`, before `content` reads it: the first sees 1
        // and is served, the second sees 2 and is refused.
        let mut first = open(addr);
        assert!(ping(&mut first), "gpc0 is 1 for the first connection");
        let mut second = open(addr);
        assert!(closed(&mut second), "content reads the gpc0 that session set");
    });
}

#[test]
fn many_connections_at_once_from_several_threads_give_back_every_count() {
    let t = table();
    let r = rules(&["connection track-sc0 src table t"]);
    let t2 = t.clone();
    serving(echo_server(), cfg(r, &t), move |addr| {
        let workers: Vec<_> = (0..4)
            .map(|_| {
                std::thread::spawn(move || {
                    for _ in 0..50 {
                        let mut c = open(addr);
                        assert!(ping(&mut c));
                    }
                })
            })
            .collect();
        for w in workers {
            w.join().unwrap();
        }
        wait_for(&t2, "all given back", |(cur, ..)| cur == 0);
        assert_eq!(seen(&t2).1, 200, "every connection counted once");
        // A connection tracked in `connection` is a session too: sess_cnt goes up with it.
        let sessions = t2.lookup(&Key::Ip(LOOPBACK)).unwrap().and_then(|e| e.get(DataType::SessCnt, 0)).map(|v| v.as_i128());
        assert_eq!(sessions, Some(200), "sess_cnt");
    });
}

#[test]
fn a_rule_that_names_no_table_is_a_load_error_with_its_line() {
    let rule = RuleText { text: "connection track-sc0 src table nosuch".into(), file: "proxy.yaml".into(), line: 7, col: 1 };
    let set = AclSet::new().with_tables(["t".to_string()]);
    let e = TcpRules::compile(&[], &[rule], set).expect_err("accepted");
    assert!(e.contains("proxy.yaml:7") && e.contains("nosuch"), "{e}");
}

#[test]
fn an_expired_entry_is_not_read_by_table_fetches_or_in_table() {
    let schema = TableSchema {
        name: "t".into(),
        key_type: KeyType::Ip,
        key_len: 0,
        size: 100,
        expire: Duration::from_millis(200),
        nopurge: false,
        peers: false,
        data: vec![(DataType::Gpt0, None), (DataType::Gpc0, None)],
        gpc_rate_len: 0,
    };
    let t = Arc::new(StickTable::new(schema, 1).unwrap());
    let entry = t.lookup_or_insert(&Key::Ip(LOOPBACK), 0).unwrap();
    assert!(entry.set_gpt(0, 1, 0));
    assert_eq!(entry.inc_gpc(0, 0), Some(1));
    let r = rules(&[
        "connection reject if { src_get_gpt0(t) eq 1 }",
        "connection reject if { src,in_table(t) }",
    ]);
    serving(echo_server(), cfg(r, &t), move |addr| {
        // Before expiry the entry is live and both rules reject.
        let mut c1 = open(addr);
        assert!(closed(&mut c1), "live entry must reject");
        // Wait past the 200ms expiry without calling purge: the entry is still in the shard,
        // but rules must treat it as absent.
        std::thread::sleep(Duration::from_millis(300));
        let mut c2 = open(addr);
        assert!(ping(&mut c2), "expired entry must not match src_get_gpt0 or in_table");
    });
}

#[test]
fn a_pinned_entry_stays_live_past_its_expire_window() {
    let schema = TableSchema {
        name: "t".into(),
        key_type: KeyType::Ip,
        key_len: 0,
        size: 100,
        expire: Duration::from_millis(200),
        nopurge: false,
        peers: false,
        data: vec![(DataType::ConnCur, None), (DataType::Gpt0, None)],
        gpc_rate_len: 0,
    };
    let t = Arc::new(StickTable::new(schema, 1).unwrap());
    let guard = t.track(&Key::Ip(LOOPBACK), 0).unwrap();
    assert!(guard.set_gpt(0, 1, 0));
    let r = rules(&["connection reject if { src_get_gpt0(t) eq 1 }"]);
    serving(echo_server(), cfg(r, &t), move |addr| {
        std::thread::sleep(Duration::from_millis(300));
        let mut c = open(addr);
        assert!(closed(&mut c), "pinned entry must remain visible while tracked");
        drop(guard);
        let mut c2 = open(addr);
        assert!(ping(&mut c2), "unpinned expired entry becomes absent immediately");
    });
}
