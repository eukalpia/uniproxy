//! What is told about the clients of a TCP listener when they have gone.

use std::cell::RefCell;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use uniproxy_config::model::RuleText;
use uniproxy_core::gate::{Gate, Global};
use uniproxy_core::lb::{Algo, Pool, ServerSpec};
use uniproxy_core::meter::Meter;
use uniproxy_core::tcp::{TcpProxyConfig, serve};
use uniproxy_core::tcp_rules::TcpRules;
use uniproxy_core::visit::{Journal, Visit};
use uniproxy_rt::{self as rt, LocalAccept, TcpListener};

/// A server that does `act` with every connection.
fn server(act: impl Fn(TcpStream) + Send + 'static) -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || l.incoming().for_each(|s| act(s.unwrap())));
    addr
}

fn echo(mut s: TcpStream) {
    let mut got = [0; 100];
    while let Ok(n @ 1..) = s.read(&mut got) {
        s.write_all(&got[..n]).unwrap();
    }
}

/// An address where nothing listens: the system gives port 1 to nobody, not to a test that runs at
/// the same time either.
fn dead() -> SocketAddr {
    ([127, 0, 0, 1], 1).into()
}

fn spec(addr: SocketAddr) -> ServerSpec {
    ServerSpec::new(uniproxy_core::lb::Addrs::named(addr.to_string(), vec![addr]))
}

fn rules(texts: &[&str]) -> Option<Arc<TcpRules>> {
    let rule = |t: &&str| RuleText { text: t.to_string(), file: "t.yaml".into(), line: 1, col: 1 };
    TcpRules::compile(&[], &texts.iter().map(rule).collect::<Vec<_>>(), Default::default()).unwrap().map(Arc::new)
}

fn with(r: &[&str]) -> TcpProxyConfig {
    TcpProxyConfig { rules: rules(r), ..cfg() }
}

fn cfg() -> TcpProxyConfig {
    TcpProxyConfig {
            stick: None,
        connect_timeout: Duration::from_secs(2),
        queue_timeout: Duration::from_millis(50),
        patience: Duration::from_millis(300).into(),
        retries: 2,
        abort_on_close: false,
        accept_proxy: false,
        tls: None,
        gate: Gate::new("t", 100, Global::new(100)),
        proxy_header_timeout: Duration::from_millis(50),
        rules: None,
        server_opts: Default::default(),
    }
}

#[derive(Debug, Clone, PartialEq)]
struct Told {
    end: &'static str,
    server: Option<usize>,
    retries: u32,
    up: u64,
    down: u64,
    client: SocketAddr,
    waited: bool,
    connected: bool,
}

/// What is told after `client`, which gets the address of the listener, has ended and nobody is
/// connected any more.
fn after(servers: Vec<ServerSpec>, cfg: TcpProxyConfig, client: impl FnOnce(SocketAddr) + Send + 'static) -> Vec<Told> {
    let told = Rc::new(RefCell::new(Vec::new()));
    let t = told.clone();
    let journal = Rc::new(move |v: &Visit| {
        let (up, down) = (v.up.get(), v.down.get());
        let (waited, connected) = (v.queued.is_some_and(|q| q >= Duration::from_millis(50)), v.connect.is_some());
        t.borrow_mut().push(Told { end: v.end, server: v.server.as_ref().map(|s| s.index()), retries: v.retries, up, down, client: v.ends.client.inet().unwrap(), waited, connected });
    });
    visited(servers, cfg, client, journal);
    Rc::try_unwrap(told).unwrap().into_inner()
}

/// Serves `client`, which gets the address of the listener, until nobody is connected.
fn visited(servers: Vec<ServerSpec>, cfg: TcpProxyConfig, client: impl FnOnce(SocketAddr) + Send + 'static, journal: Journal) {
    rt::block_on(async move {
        let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = l.local_addr().unwrap();
        let pool = Pool::with_limits(servers, Algo::RoundRobin);
        let gate = cfg.gate.clone();
        rt::spawn(serve(LocalAccept::Own(l), pool.picker(0), Rc::new(cfg), Meter::default(), Some(journal)));
        let client = std::thread::spawn(move || client(addr));
        while !client.is_finished() || gate.open() > 0 {
            rt::sleep(Duration::from_millis(2)).await;
        }
        client.join().unwrap();
    });
}

/// Sends `hello` and reads to the end.
fn hello(addr: SocketAddr) {
    let mut c = TcpStream::connect(addr).unwrap();
    let _ = c.write_all(b"hello").and_then(|()| c.shutdown(Shutdown::Write));
    let _ = c.read_to_end(&mut Vec::new());
}

/// Closing sends a reset.
fn abort(s: TcpStream) {
    let l = libc::linger { l_onoff: 1, l_linger: 0 };
    // SAFETY: valid fd and a correctly sized linger struct.
    let r = unsafe {
        let (at, len) = ((&raw const l).cast(), size_of::<libc::linger>() as libc::socklen_t);
        libc::setsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_LINGER, at, len)
    };
    assert_eq!(r, 0);
}

fn only(told: Vec<Told>) -> Told {
    assert_eq!(told.len(), 1, "{told:?}");
    told[0].clone()
}

#[test]
fn a_connection_that_ends_well() {
    let t = only(after(vec![spec(server(echo))], cfg(), hello));
    assert_eq!((t.end, t.server, t.retries, t.up, t.down), ("--", Some(0), 0, 5, 5));
    assert!(t.connected && !t.waited);
}

#[test]
fn who_ended_a_connection_that_broke() {
    let reset_by_client = |addr| {
        let mut c = TcpStream::connect(addr).unwrap();
        c.write_all(b"hello").unwrap();
        c.read_exact(&mut [0; 5]).unwrap();
        abort(c);
    };
    let t = only(after(vec![spec(server(echo))], cfg(), reset_by_client));
    assert_eq!((t.end, t.up, t.down), ("CD", 5, 5));

    let resets = |mut s: TcpStream| {
        s.read_exact(&mut [0; 5]).unwrap();
        abort(s);
    };
    let stays = |addr| {
        let mut c = TcpStream::connect(addr).unwrap();
        c.write_all(b"hello").unwrap();
        let _ = c.read(&mut [0; 5]);
    };
    let t = only(after(vec![spec(server(resets))], cfg(), stays));
    assert_eq!((t.end, t.up, t.down), ("SD", 5, 0));

    let silent = |addr| assert_eq!(TcpStream::connect(addr).unwrap().read(&mut [0; 5]).unwrap(), 0);
    let t = only(after(vec![spec(server(echo))], cfg(), silent));
    assert_eq!((t.end, t.up, t.down), ("cD", 0, 0));
}

#[test]
fn a_server_that_cannot_be_reached() {
    let t = only(after(vec![spec(dead()), spec(dead()), spec(dead())], cfg(), hello));
    assert_eq!((t.end, t.retries, t.up), ("SC", 2, 0));
    assert!(t.server.is_some(), "the last one that was tried");

    let t = only(after(vec![spec(dead()), spec(server(echo))], cfg(), hello));
    assert_eq!((t.end, t.server, t.retries), ("--", Some(1), 1));
}

#[test]
fn a_client_that_waited_in_vain() {
    let one_at_a_time = ServerSpec { max_connections: Some(1), ..spec(server(echo)) };
    let two = |addr| {
        let mut first = TcpStream::connect(addr).unwrap();
        first.write_all(b"x").unwrap();
        first.read_exact(&mut [0; 1]).unwrap();
        hello(addr);
    };
    let told = after(vec![one_at_a_time], cfg(), two);
    assert_eq!((told[0].end, told[0].server, told[0].waited, told[0].connected), ("sQ", None, true, false));
    assert_eq!(told[1].end, "--");
}

/// Who ends its side may have said all it has to say, unless the listener says otherwise.
#[test]
fn a_client_that_leaves_the_queue() {
    let ends = |mut s: TcpStream| {
        let mut b = [0; 16];
        while let Ok(1..) = s.read(&mut b) {
            s.write_all(&b[..1]).unwrap();
        }
    };
    let two = |addr| {
        let mut first = TcpStream::connect(addr).unwrap();
        first.write_all(b"x").unwrap();
        first.read_exact(&mut [0; 1]).unwrap();
        let mut second = TcpStream::connect(addr).unwrap();
        second.write_all(b"y").unwrap();
        second.shutdown(Shutdown::Write).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        drop(first);
        // (What it sent is not read: that is a reset.)
        let _ = second.read_to_end(&mut Vec::new());
    };
    let one_at_a_time = || vec![ServerSpec { max_connections: Some(1), ..spec(server(ends)) }];
    let patient = || TcpProxyConfig { queue_timeout: Duration::from_secs(5), ..cfg() };
    let told = after(one_at_a_time(), patient(), two);
    assert_eq!((told[0].end, told[1].end, told[1].up), ("--", "--", 1));
    let told = after(one_at_a_time(), TcpProxyConfig { abort_on_close: true, ..patient() }, two);
    assert_eq!((told[0].end, told[0].connected, told[0].up), ("CQ", false, 0));
    assert_eq!(told[1].end, "--");
}

#[test]
fn clients_that_are_turned_away() {
    let t = only(after(vec![spec(server(echo))], with(&["content reject"]), hello));
    assert_eq!((t.end, t.server, t.connected), ("PR", None, false));
    // Meant to be as cheap as can be, also for the log.
    assert_eq!(after(vec![spec(server(echo))], with(&["connection reject"]), hello), []);
}

/// What a rule sets, the later rules see, and so does the log.
#[test]
fn the_variables_of_a_client_last_to_its_end() {
    let rules = &[
        "connection set-var(sess.first) str(a)",
        "session set-var-fmt(sess.second) %[var(sess.first)]b",
        "session unset-var(sess.first)",
        "content set-var-fmt(txn.third) %[var(sess.second)]c if { var(sess.second) ab }",
    ];
    let seen = Rc::new(RefCell::new(Vec::new()));
    let s = seen.clone();
    let journal = move |v: &Visit| s.borrow_mut().push(["sess.first", "sess.second", "txn.third"].map(|name| v.vars.get(name)));
    visited(vec![spec(server(echo))], with(rules), hello, Rc::new(journal));
    let text = |s: &'static str| Some(uniproxy_acl::sample::Sample::Str(s.as_bytes().into()));
    assert_eq!(*seen.borrow(), [[None, text("ab"), text("abc")]]);
}

#[test]
fn the_client_is_the_one_of_the_proxy_header() {
    let behind = || TcpProxyConfig { accept_proxy: true, ..cfg() };
    let announced = |addr| {
        let mut c = TcpStream::connect(addr).unwrap();
        c.write_all(b"PROXY TCP4 192.0.2.7 192.0.2.1 4000 443\r\nhello").unwrap();
        c.shutdown(Shutdown::Write).unwrap();
        c.read_to_end(&mut Vec::new()).unwrap();
    };
    let t = only(after(vec![spec(server(echo))], behind(), announced));
    assert_eq!((t.end, t.up, t.client), ("--", 5, "192.0.2.7:4000".parse().unwrap()));

    let t = only(after(vec![spec(server(echo))], behind(), hello));
    assert_eq!((t.end, t.server), ("PR", None));
}

/// The proxy ends while a client is connected.
#[test]
fn a_connection_that_is_cut_by_the_end_of_the_proxy() {
    let told = Rc::new(RefCell::new(Vec::new()));
    let t = told.clone();
    rt::block_on(async move {
        let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = l.local_addr().unwrap();
        let pool = Pool::with_limits(vec![spec(server(echo))], Algo::RoundRobin);
        let journal = Rc::new(move |v: &Visit| t.borrow_mut().push((v.end, v.up.get())));
        rt::spawn(serve(LocalAccept::Own(l), pool.picker(0), Rc::new(cfg()), Meter::default(), Some(journal)));
        let c = rt::TcpStream::connect(addr).await.unwrap();
        c.send_all(uniproxy_buf::Buf::from_vec(b"hello".to_vec())).await.0.unwrap();
        c.recv(rt::buf_pool().get()).await.0.unwrap();
    });
    assert_eq!(*told.borrow(), [("KD", 5)]);
}
