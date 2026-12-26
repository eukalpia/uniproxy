//! `balance hash <sample>`, `balance rdp-cookie` and `persist rdp-cookie` on a TCP listener, from
//! the outside: real clients, servers that say which one they are, and cookies made by hand.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_acl::cond::AclSet;
use uniproxy_config::model::{Balance, HashConfig, RuleText};
use uniproxy_core::gate::{Gate, Global};
use uniproxy_core::lb::{Addrs, Algo, Pool, Server, ServerSpec};
use uniproxy_core::meter::Meter;
use uniproxy_core::stick::Shared;
use uniproxy_core::tcp::{TcpProxyConfig, serve};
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

fn pool_of(servers: &[(&str, SocketAddr)], algo: Algo) -> Arc<Pool> {
    let specs = servers.iter().map(|(name, addr)| ServerSpec::new(Addrs::named(name.to_string(), vec![*addr]))).collect();
    Pool::with_limits(specs, algo)
}

fn server_named(pool: &Pool, name: &str) -> Arc<Server> {
    pool.servers().iter().find(|s| s.name() == name).cloned().expect("server")
}

/// The listener's configuration: `content` lines (the first bytes are read before a server is
/// chosen), and the balance and the persistence it has.
fn config(pool: &Pool, content: &[&str], balance: &Balance, persist_rdp: Option<&str>) -> Result<TcpProxyConfig, String> {
    config_with(pool, content, balance, persist_rdp, false)
}

/// `persist`: `option persist`.
fn config_with(pool: &Pool, content: &[&str], balance: &Balance, persist_rdp: Option<&str>, persist: bool) -> Result<TcpProxyConfig, String> {
    let lines: Vec<RuleText> = content.iter().map(|t| RuleText { text: t.to_string(), file: "t.yaml".into(), line: 1, col: 1 }).collect();
    let set = AclSet::new();
    let servers = pool.servers();
    let hash = HashConfig::default();
    let pins = PinLines { persist_rdp, servers: &servers, use_server: Vec::new(), named: Arc::default(), force_persist: &[], persist, redispatch: None, balance, hash: &hash };
    let rules = TcpRules::compile_with(&[], &lines, set, None, Some(pins))?;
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
        stick: Some(Shared { tables: Arc::new(Default::default()), epoch: Instant::now() }),
    })
}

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

/// Connects, sends `first` (what the rules read), reads the server's name and the echo of `first`,
/// and ping-pongs one byte so that the connection is through.
fn who_with(addr: SocketAddr, first: &[u8]) -> u8 {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(first).unwrap();
    let mut name = [0u8; 1];
    s.read_exact(&mut name).expect("the server's name");
    let mut echo = vec![0u8; first.len()];
    s.read_exact(&mut echo).expect("the echo of the first bytes");
    s.write_all(b"p").unwrap();
    let mut pong = [0u8; 1];
    s.read_exact(&mut pong).expect("the echo");
    name[0]
}

fn who(addr: SocketAddr) -> u8 {
    who_with(addr, b"")
}

/// The first bytes of a client whose RDP cookie is `value`: the 11-byte header, then the cookie.
fn rdp_first_bytes(value: &str) -> Vec<u8> {
    let mut v = vec![0u8; 11];
    v.extend_from_slice(format!("Cookie: msts={value}\r\n").as_bytes());
    v
}

/// The cookie that names a server on 127.0.0.1 with `port`: the address as the decimal of its
/// little-endian bytes, the port with its bytes swapped.
fn cookie_for(port: u16) -> String {
    let ip = u32::from_le_bytes([127, 0, 0, 1]);
    format!("{ip}.{}.0000", port.swap_bytes())
}

fn port_of(addr: SocketAddr) -> u16 {
    addr.port()
}

#[test]
fn balance_hash_src_sends_one_client_to_one_server() {
    let (a, b) = (named_server(b'A'), named_server(b'B'));
    let pool = pool_of(&[("A", a), ("B", b)], Algo::Hash);
    let cfg = config(&pool, &[], &Balance::Hash("src".into()), None).unwrap();
    serving(pool, cfg, |addr| {
        let first = who(addr);
        for _ in 0..3 {
            assert_eq!(who(addr), first, "the same client hashes to the same server");
        }
    });
}

/// Without a hash the same client alternates between the servers, so the test above proves the hash.
#[test]
fn without_a_hash_the_same_client_alternates() {
    let (a, b) = (named_server(b'A'), named_server(b'B'));
    let pool = pool_of(&[("A", a), ("B", b)], Algo::RoundRobin);
    let cfg = config(&pool, &[], &Balance::RoundRobin, None).unwrap();
    serving(pool, cfg, |addr| {
        assert_eq!(who(addr), b'A');
        assert_eq!(who(addr), b'B');
    });
}

#[test]
fn balance_rdp_cookie_hashes_the_cookie_value() {
    let (a, b) = (named_server(b'A'), named_server(b'B'));
    let pool = pool_of(&[("A", a), ("B", b)], Algo::Hash);
    let cfg = config(&pool, &["inspect-delay 2s", "content accept if { req.len ge 4 }"], &Balance::RdpCookie("msts".into()), None).unwrap();
    serving(pool, cfg, |addr| {
        let first = rdp_first_bytes("alice");
        let got = who_with(addr, &first);
        assert_eq!(who_with(addr, &first), got, "the same cookie, the same server");
        assert_eq!(who_with(addr, &first), got);
    });
}

/// `persist rdp-cookie`: the cookie names the server by its address and port, and it is taken even
/// though round robin would have taken the other one first.
#[test]
fn persist_rdp_cookie_takes_the_server_the_cookie_names() {
    let (a, b) = (named_server(b'A'), named_server(b'B'));
    let (port_a, port_b) = (port_of(a), port_of(b));
    let pool = pool_of(&[("A", a), ("B", b)], Algo::RoundRobin);
    let cfg = config(&pool, &["inspect-delay 2s", "content accept if { req.len ge 4 }"], &Balance::RoundRobin, Some("msts")).unwrap();
    serving(pool, cfg, move |addr| {
        let _ = port_a;
        assert_eq!(who_with(addr, &rdp_first_bytes(&cookie_for(port_b))), b'B', "round robin would start with A");
        assert_eq!(who_with(addr, &rdp_first_bytes(&cookie_for(port_b))), b'B', "and again");
    });
}

/// A cookie that names a server which is down is not taken: the balancer decides.
#[test]
fn persist_rdp_cookie_does_not_take_a_down_server() {
    let (a, b) = (named_server(b'A'), named_server(b'B'));
    let port_b = port_of(b);
    let pool = pool_of(&[("A", a), ("B", b)], Algo::RoundRobin);
    server_named(&pool, "B").set_up(false);
    let cfg = config(&pool, &["inspect-delay 2s", "content accept if { req.len ge 4 }"], &Balance::RoundRobin, Some("msts")).unwrap();
    serving(pool, cfg, move |addr| {
        assert_eq!(who_with(addr, &rdp_first_bytes(&cookie_for(port_b))), b'A');
    });
}

/// `option persist`: the server that the cookie names is tried although its checks say it is down.
#[test]
fn persist_rdp_cookie_takes_a_down_server_with_option_persist() {
    let (a, b) = (named_server(b'A'), named_server(b'B'));
    let port_b = port_of(b);
    let pool = pool_of(&[("A", a), ("B", b)], Algo::RoundRobin);
    server_named(&pool, "B").set_up(false);
    let lines = ["inspect-delay 2s", "content accept if { req.len ge 4 }"];
    let cfg = config_with(&pool, &lines, &Balance::RoundRobin, Some("msts"), true).unwrap();
    serving(pool, cfg, move |addr| {
        assert_eq!(who_with(addr, &rdp_first_bytes(&cookie_for(port_b))), b'B');
    });
}

/// A cookie that names no server of the listener: the balancer decides, as with no cookie.
#[test]
fn persist_rdp_cookie_for_an_unknown_server_is_the_balancers_choice() {
    let (a, b) = (named_server(b'A'), named_server(b'B'));
    let pool = pool_of(&[("A", a), ("B", b)], Algo::RoundRobin);
    let cfg = config(&pool, &["inspect-delay 2s", "content accept if { req.len ge 4 }"], &Balance::RoundRobin, Some("msts")).unwrap();
    serving(pool, cfg, |addr| {
        assert_eq!(who_with(addr, &rdp_first_bytes("16777343.1.0000")), b'A');
        assert_eq!(who_with(addr, &rdp_first_bytes("16777343.1.0000")), b'B');
    });
}

/// HAProxy casts the cookie's port to 16 bits; here a port above 65535 names no server, so the
/// number that would wrap around to the server's port does not take it.
#[test]
fn a_cookie_port_that_overflows_16_bits_names_no_server() {
    let (a, b) = (named_server(b'A'), named_server(b'B'));
    let port_b = port_of(b);
    let pool = pool_of(&[("A", a), ("B", b)], Algo::RoundRobin);
    let cfg = config(&pool, &["inspect-delay 2s", "content accept if { req.len ge 4 }"], &Balance::RoundRobin, Some("msts")).unwrap();
    serving(pool, cfg, move |addr| {
        let wrapped = u32::from(port_b.swap_bytes()) + 65536;
        let value = format!("{}.{wrapped}.0000", u32::from_le_bytes([127, 0, 0, 1]));
        assert_eq!(who_with(addr, &rdp_first_bytes(&value)), b'A', "the balancer's first choice, not B");
    });
}
