use std::cell::RefCell;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream as StdStream};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use uniproxy_buf::Buf;
use uniproxy_core::gate::{Gate, Global};
use uniproxy_core::lb::{Addrs, Algo, Pool, ServerSpec};
use uniproxy_core::proxy_protocol::{self, ProxyHeader, ProxyInfo};
use uniproxy_core::meter::Meter;
use uniproxy_core::tcp::{SendProxy, TcpProxyConfig, serve};
use uniproxy_rt::{self as rt, LocalAccept, TcpListener};

pub(crate) fn cfg() -> TcpProxyConfig {
    TcpProxyConfig {
        stick: None,
        connect_timeout: Duration::from_secs(2),
        queue_timeout: Duration::from_secs(2),
        patience: Duration::from_secs(5).into(),
        retries: 3,
        abort_on_close: false,
        accept_proxy: false.into(),
        tls: None,
        gate: Gate::new("t", 10_000, Global::new(10_000)),
        proxy_header_timeout: Duration::from_millis(200),
        rules: None,
    }
}

fn dead_addr() -> SocketAddr {
    ([127, 0, 0, 1], 1).into()
}

/// Echo backend inside the runtime.
fn echo_backend() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    rt::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            rt::spawn(async move {
                let mut buf = rt::buf_pool().get();
                loop {
                    let (r, b) = s.recv(buf).await;
                    buf = b;
                    if !matches!(r, Ok(n) if n > 0) {
                        let _ = s.shutdown_write();
                        return;
                    }
                    let (r, b) = s.send_all(buf).await;
                    buf = b;
                    buf.clear();
                    if r.is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

/// Backend that answers every connection with `id` and closes.
fn id_backend(id: u8) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    rt::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            rt::spawn(async move {
                let _ = s.send_all(Buf::from_vec(vec![id])).await;
            });
        }
    });
    addr
}

/// Backend that records the first bytes it receives on each connection (up to EOF).
pub(crate) fn recording_backend(log: Rc<RefCell<Vec<Vec<u8>>>>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    rt::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let log = log.clone();
            rt::spawn(async move {
                let mut got = Vec::new();
                let mut buf = rt::buf_pool().get();
                loop {
                    let (r, b) = s.recv(buf).await;
                    buf = b;
                    match r {
                        Ok(n) if n > 0 => {
                            got.extend_from_slice(buf.as_slice());
                            buf.clear();
                        }
                        _ => break,
                    }
                }
                log.borrow_mut().push(got);
                let _ = s.send_all(Buf::from_vec(b"ok".to_vec())).await;
            });
        }
    });
    addr
}

/// Starts the proxy on a fresh port; returns its address.
fn start_proxy(backends: Vec<SocketAddr>, algo: Algo, cfg: TcpProxyConfig) -> SocketAddr {
    front(Pool::new(backends.into_iter().map(|a| (a, 1, false)).collect(), algo), cfg)
}

/// A proxy to one server that gets a PROXY header.
pub(crate) fn announcing_proxy(backend: SocketAddr, send_proxy: SendProxy, cfg: TcpProxyConfig) -> SocketAddr {
    let spec = ServerSpec { send_proxy: send_proxy.into(), ..ServerSpec::new(Addrs::named("app", vec![backend])) };
    front(Pool::with_limits(vec![spec], Algo::RoundRobin), cfg)
}

fn front(pool: Arc<Pool>, cfg: TcpProxyConfig) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    rt::spawn(serve(LocalAccept::Own(l), pool.picker(0), Rc::new(cfg), Meter::default(), None));
    addr
}

/// Runs blocking client code on a std thread while the runtime keeps serving.
pub(crate) async fn client<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let out = Arc::new(Mutex::new(None));
    let o = out.clone();
    let h = std::thread::spawn(move || {
        let v = f();
        *o.lock().unwrap() = Some(v);
    });
    while !h.is_finished() {
        rt::sleep(Duration::from_millis(2)).await;
    }
    h.join().unwrap();
    out.lock().unwrap().take().unwrap()
}

fn read_all(s: &mut StdStream) -> Vec<u8> {
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut v = Vec::new();
    s.read_to_end(&mut v).unwrap();
    v
}

#[test]
fn proxies_echo_both_ways() {
    rt::block_on(async {
        let p = start_proxy(vec![echo_backend()], Algo::RoundRobin, cfg());
        let got = client(move || {
            let mut c = StdStream::connect(p).unwrap();
            let msg: Vec<u8> = (0..1_000_000u32).map(|i| (i % 253) as u8).collect();
            let mut w = c.try_clone().unwrap();
            let m2 = msg.clone();
            let t = std::thread::spawn(move || {
                w.write_all(&m2).unwrap();
                w.shutdown(std::net::Shutdown::Write).unwrap();
            });
            let got = read_all(&mut c);
            t.join().unwrap();
            got == msg
        })
        .await;
        assert!(got);
    });
}

#[test]
fn round_robin_spreads_connections() {
    rt::block_on(async {
        let p = start_proxy(vec![id_backend(1), id_backend(2), id_backend(3)], Algo::RoundRobin, cfg());
        let counts = client(move || {
            let mut counts = [0u32; 4];
            for _ in 0..30 {
                let mut c = StdStream::connect(p).unwrap();
                let v = read_all(&mut c);
                counts[v[0] as usize] += 1;
            }
            counts
        })
        .await;
        assert_eq!(&counts[1..], &[10, 10, 10]);
    });
}

#[test]
fn retries_on_dead_backend() {
    rt::block_on(async {
        let p = start_proxy(vec![dead_addr(), id_backend(7)], Algo::RoundRobin, cfg());
        let ok = client(move || {
            (0..10).all(|_| {
                let mut c = StdStream::connect(p).unwrap();
                read_all(&mut c) == [7]
            })
        })
        .await;
        assert!(ok);
    });
}

/// The only server of the pool is tried again after a wait of the connect timeout (HAProxy), not
/// given up at once.
#[test]
fn a_retry_on_the_only_server_waits_for_the_connect_timeout() {
    rt::block_on(async {
        let c = TcpProxyConfig { connect_timeout: Duration::from_millis(300), retries: 2, ..cfg() };
        let p = start_proxy(vec![dead_addr()], Algo::RoundRobin, c);
        let (empty, took) = client(move || {
            let t = Instant::now();
            let mut c = StdStream::connect(p).unwrap();
            let v = read_all(&mut c);
            (v.is_empty(), t.elapsed())
        })
        .await;
        assert!(empty);
        assert!(took >= Duration::from_millis(550), "two waits of 300ms: {took:?}");
        assert!(took < Duration::from_secs(3), "{took:?}");
    });
}

#[test]
fn all_backends_dead_closes_client_quickly() {
    rt::block_on(async {
        let p = start_proxy(vec![dead_addr(), dead_addr()], Algo::RoundRobin, cfg());
        let (empty, took) = client(move || {
            let t = Instant::now();
            let mut c = StdStream::connect(p).unwrap();
            let v = read_all(&mut c);
            (v.is_empty(), t.elapsed())
        })
        .await;
        assert!(empty);
        assert!(took < Duration::from_millis(500), "{took:?}");
    });
}

#[test]
fn half_close_delivers_full_response() {
    rt::block_on(async {
        let log = Rc::new(RefCell::new(Vec::new()));
        let p = start_proxy(vec![recording_backend(log.clone())], Algo::RoundRobin, cfg());
        let resp = client(move || {
            let mut c = StdStream::connect(p).unwrap();
            c.write_all(b"question").unwrap();
            c.shutdown(std::net::Shutdown::Write).unwrap();
            read_all(&mut c)
        })
        .await;
        assert_eq!(resp, b"ok");
        assert_eq!(log.borrow().as_slice(), &[b"question".to_vec()]);
    });
}

#[test]
fn idle_timeout_closes_silent_connection() {
    rt::block_on(async {
        let mut c = cfg();
        c.patience = Duration::from_millis(100).into();
        let p = start_proxy(vec![echo_backend()], Algo::RoundRobin, c);
        let took = client(move || {
            let t = Instant::now();
            let mut s = StdStream::connect(p).unwrap();
            assert!(read_all(&mut s).is_empty());
            t.elapsed()
        })
        .await;
        assert!(took >= Duration::from_millis(90) && took < Duration::from_secs(1), "{took:?}");
    });
}

pub(crate) fn expect_header(got: &[u8]) -> (ProxyHeader, Vec<u8>) {
    match proxy_protocol::parse(got).unwrap() {
        Some((ProxyInfo::Proxied(h), n)) => (h, got[n..].to_vec()),
        other => panic!("no PROXY header: {other:?} in {got:?}"),
    }
}

#[test]
fn send_proxy_v1_and_v2_reach_backend() {
    for mode in [SendProxy::V1, SendProxy::V2] {
        rt::block_on(async move {
            let log = Rc::new(RefCell::new(Vec::new()));
            let p = announcing_proxy(recording_backend(log.clone()), mode, cfg());
            let local = client(move || {
                let mut s = StdStream::connect(p).unwrap();
                let local = s.local_addr().unwrap();
                s.write_all(b"payload").unwrap();
                s.shutdown(std::net::Shutdown::Write).unwrap();
                read_all(&mut s);
                local
            })
            .await;
            let (h, rest) = expect_header(&log.borrow()[0]);
            assert_eq!(h.src, local, "{mode:?}");
            assert_eq!(h.dst, p, "{mode:?}");
            assert_eq!(rest, b"payload");
        });
    }
}

#[test]
fn accept_proxy_header_is_consumed_and_its_addresses_forwarded() {
    rt::block_on(async {
        let log = Rc::new(RefCell::new(Vec::new()));
        let mut c = cfg();
        c.accept_proxy = true.into();
        let p = announcing_proxy(recording_backend(log.clone()), SendProxy::V2, c);
        client(move || {
            let mut s = StdStream::connect(p).unwrap();
            // Header and first payload bytes in one write: the leftover must not be lost.
            s.write_all(b"PROXY TCP4 203.0.113.7 198.51.100.1 4242 443\r\nhello").unwrap();
            s.shutdown(std::net::Shutdown::Write).unwrap();
            read_all(&mut s);
        })
        .await;
        let (h, rest) = expect_header(&log.borrow()[0]);
        assert_eq!(h.src, "203.0.113.7:4242".parse().unwrap());
        assert_eq!(h.dst, "198.51.100.1:443".parse().unwrap());
        assert_eq!(rest, b"hello");
    });
}

#[test]
fn garbage_instead_of_proxy_header_closes() {
    rt::block_on(async {
        let log = Rc::new(RefCell::new(Vec::new()));
        let mut c = cfg();
        c.accept_proxy = true.into();
        let p = start_proxy(vec![recording_backend(log.clone())], Algo::RoundRobin, c);
        let resp = client(move || {
            let mut s = StdStream::connect(p).unwrap();
            s.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
            read_all(&mut s)
        })
        .await;
        assert!(resp.is_empty());
        assert!(log.borrow().is_empty(), "backend must not be contacted");
    });
}

#[test]
fn slow_proxy_header_times_out() {
    rt::block_on(async {
        let mut c = cfg();
        c.accept_proxy = true.into();
        let p = start_proxy(vec![echo_backend()], Algo::RoundRobin, c);
        let took = client(move || {
            let t = Instant::now();
            let mut s = StdStream::connect(p).unwrap();
            s.write_all(b"PROXY TCP4 1.2.3.4").unwrap(); // valid prefix, then silence
            assert!(read_all(&mut s).is_empty());
            t.elapsed()
        })
        .await;
        assert!(took >= Duration::from_millis(180) && took < Duration::from_secs(2), "{took:?}");
    });
}

#[test]
fn max_connections_holds_the_excess_client_until_one_ends() {
    rt::block_on(async {
        let c = cfg();
        c.gate.set_max_connections(2);
        let p = start_proxy(vec![echo_backend()], Algo::RoundRobin, c);
        let (waited, echoed) = client(move || {
            let mut a = StdStream::connect(p).unwrap();
            let mut b = StdStream::connect(p).unwrap();
            for s in [&mut a, &mut b] {
                s.write_all(b"x").unwrap();
                let mut one = [0u8; 1];
                s.read_exact(&mut one).unwrap();
            }
            let mut third = StdStream::connect(p).unwrap();
            third.write_all(b"y").unwrap();
            third.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
            let mut one = [0u8; 1];
            let waited = third.read_exact(&mut one).is_err();
            drop(a);
            third.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let echoed = third.read_exact(&mut one).is_ok() && one == *b"y";
            (waited, echoed)
        })
        .await;
        assert!(waited, "the third client waits while two are connected");
        assert!(echoed, "and is served when one leaves");
    });
}

#[test]
fn a_disabled_frontend_keeps_its_clients_and_takes_no_new_ones_until_enabled() {
    rt::block_on(async {
        let c = cfg();
        let gate = c.gate.clone();
        let p = start_proxy(vec![echo_backend()], Algo::RoundRobin, c);
        let (refused, served) = client(move || {
            gate.set_enabled(false);
            let mut c = StdStream::connect(p).unwrap();
            c.write_all(b"x").unwrap();
            c.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
            let mut one = [0u8; 1];
            let refused = c.read_exact(&mut one).is_err();
            gate.set_enabled(true);
            c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let served = c.read_exact(&mut one).is_ok() && one == *b"x";
            (refused, served)
        })
        .await;
        assert!(refused, "a disabled frontend does not accept the waiting client");
        assert!(served, "and accepts it once it is enabled again");
    });
}

pub(crate) fn rules(lines: &[&str]) -> Option<Arc<uniproxy_core::tcp_rules::TcpRules>> {
    let texts: Vec<uniproxy_config::model::RuleText> = lines
        .iter()
        .enumerate()
        .map(|(i, t)| uniproxy_config::model::RuleText { text: t.to_string(), file: "t.yaml".into(), line: i + 1, col: 1 })
        .collect();
    uniproxy_core::tcp_rules::TcpRules::compile(&[], &texts, Default::default()).unwrap().map(Arc::new)
}

#[test]
fn content_rules_inspect_the_first_bytes_before_any_server_is_contacted() {
    rt::block_on(async {
        let log = Rc::new(RefCell::new(Vec::new()));
        let b = recording_backend(log.clone());
        let mut c = cfg();
        c.rules = rules(&["inspect-delay 2s", "content reject if { req.payload(0,4) -m str EVIL }", "content accept if { req.len ge 4 }"]);
        let p = start_proxy(vec![b], Algo::RoundRobin, c);
        let (evil, good) = client(move || {
            // Bytes arrive in two pieces: the rules wait for the 4 they need.
            let mut e = StdStream::connect(p).unwrap();
            e.write_all(b"EV").unwrap();
            std::thread::sleep(Duration::from_millis(50));
            let _ = e.write_all(b"IL and more");
            patient(&e);
            let mut evil = Vec::new();
            if let Err(err) = e.read_to_end(&mut evil) {
                assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset, "{err}");
            }
            let mut g = StdStream::connect(p).unwrap();
            g.write_all(b"GO").unwrap();
            std::thread::sleep(Duration::from_millis(50));
            g.write_all(b"OD data").unwrap();
            g.shutdown(std::net::Shutdown::Write).unwrap();
            (evil, read_all(&mut g))
        })
        .await;
        assert!(evil.is_empty(), "rejected without a reply");
        assert_eq!(good, b"ok");
        rt::sleep(Duration::from_millis(50)).await;
        let seen = log.borrow();
        assert_eq!(seen.len(), 1, "the rejected client never reached the backend");
        assert_eq!(seen[0], b"GOOD data", "inspected bytes are forwarded intact");
    });
}

/// The example of the manual: with `WAIT_END` a client waits for the whole delay.
#[test]
fn wait_end_holds_a_client_until_the_delay_is_over() {
    rt::block_on(async {
        let mut c = cfg();
        c.rules = rules(&["inspect-delay 200ms", "content accept if { src 10.0.0.0/8 }", "content accept if WAIT_END"]);
        let p = start_proxy(vec![echo_backend()], Algo::RoundRobin, c);
        let took = client(move || {
            let mut s = StdStream::connect(p).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let started = std::time::Instant::now();
            s.write_all(b"x").unwrap();
            s.read_exact(&mut [0]).unwrap();
            started.elapsed()
        })
        .await;
        assert!(took >= Duration::from_millis(190), "{took:?}");
    });
}

/// Limits the reads of a client that the listener may have turned away already. macOS refuses the
/// option on a connection that has been reset; there a read returns at once without it.
fn patient(s: &StdStream) {
    match s.set_read_timeout(Some(Duration::from_secs(5))) {
        Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {}
        set => set.unwrap(),
    }
}

#[test]
fn rules_count_what_the_listener_does() {
    // One client is served; the next one finds a connection to the server and goes.
    rt::block_on(async {
        let mut c = cfg();
        c.rules = rules(&["session reject if { be_conn ge 1 } { fe_conn ge 2 } { nbsrv 1 }"]);
        let p = start_proxy(vec![echo_backend()], Algo::RoundRobin, c);
        let (first, second) = client(move || {
            let mut one = [0u8; 1];
            let mut a = StdStream::connect(p).unwrap();
            a.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            a.write_all(b"x").unwrap();
            let first = a.read_exact(&mut one).is_ok();
            let mut b = StdStream::connect(p).unwrap();
            patient(&b);
            let _ = b.write_all(b"y");
            (first, b.read_exact(&mut one).is_ok())
        })
        .await;
        assert!(first && !second, "{first} {second}");
    });
}

#[test]
fn connection_rules_drop_at_accept_and_bad_rules_are_config_errors() {
    rt::block_on(async {
        let mut c = cfg();
        c.rules = rules(&["connection reject if { src 127.0.0.0/8 }"]);
        let p = start_proxy(vec![echo_backend()], Algo::RoundRobin, c);
        let got = client(move || {
            let mut s = StdStream::connect(p).unwrap();
            let _ = s.write_all(b"hello");
            patient(&s);
            let mut v = Vec::new();
            // Closed (or reset: we close with the client's bytes unread) without a reply.
            match s.read_to_end(&mut v) {
                Ok(_) => v,
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => Vec::new(),
                Err(e) => panic!("{e}"),
            }
        })
        .await;
        assert!(got.is_empty());
    });
    let texts = vec![
        uniproxy_config::model::RuleText { text: "content set-header X y".into(), file: "t.yaml".into(), line: 7, col: 1 },
        uniproxy_config::model::RuleText { text: "frobnicate".into(), file: "t.yaml".into(), line: 8, col: 1 },
    ];
    let e = uniproxy_core::tcp_rules::TcpRules::compile(&[], &texts, Default::default()).unwrap_err();
    assert!(e.contains("t.yaml:7") && e.contains("t.yaml:8"), "{e}");
}
