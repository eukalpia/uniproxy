//! The connections of a check (`health.then`) against real local listeners: each connection is made
//! and judged in turn, under the check's one timeout, and a failure of any of them fails the check.

use crate::support::check_all;

use std::future::Future;
use std::net::{SocketAddr, TcpListener as StdListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use uniproxy_acl::cond::AclSet;
use uniproxy_core::announce::Introduction;
use uniproxy_core::health::{ChecksBuilder, run_checks};
use uniproxy_core::lb::{Addrs, ServerSpec};
use uniproxy_core::upstream::TlsBuilder;
use uniproxy_buf::Buf;
use uniproxy_config::model::{CheckKind, CheckLink, ExpectOpts, HealthCheck, LinkConnect, TcpExpect, TcpStep};
use uniproxy_core::health::CheckParams;
use uniproxy_core::lb::{Algo, Pool};
use uniproxy_rt::{self as rt, TcpListener, TcpStream};

/// A check with quick timing: a failure takes the server down at once, and the reasons are logged.
fn check(h: HealthCheck) -> CheckParams {
    let h = HealthCheck {
        every: Duration::from_millis(20),
        timeout: Duration::from_millis(500),
        rise: 1,
        fall: 1,
        log_checks: true,
        ..h
    };
    CheckParams::compile(&h, &AclSet::new()).unwrap()
}

/// A link to `port` whose connection runs `probe`.
fn link(port: u16, probe: HealthCheck) -> CheckLink {
    CheckLink { connect: LinkConnect { port: Some(port), ..LinkConnect::default() }, probe }
}

/// A tcp probe of `steps`, the kind of the check.
fn steps(steps: Vec<TcpStep>) -> HealthCheck {
    HealthCheck { tcp_steps: steps, ..HealthCheck::tcp() }
}

fn expect(bytes: &[u8]) -> TcpStep {
    TcpStep::Expect(TcpExpect::String(bytes.to_vec()), None, ExpectOpts::default())
}

fn port(addr: SocketAddr) -> u16 {
    addr.port()
}

/// A port where nothing listens: bound and released at once.
fn closed_port() -> u16 {
    let l = StdListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

/// Serves each accepted connection with `f`, on the runtime that runs the check.
fn serve<F, Fut>(f: F) -> SocketAddr
where
    F: Fn(TcpStream) -> Fut + 'static,
    Fut: Future<Output = ()> + 'static,
{
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    let f = Arc::new(f);
    rt::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let f = f.clone();
            rt::spawn(async move { f(s).await });
        }
    });
    addr
}

/// The bytes of the first read of a connection (what the client sent first).
async fn first_bytes(s: &TcpStream) -> Vec<u8> {
    let (r, buf) = s.recv(rt::buf_pool().get()).await;
    match r {
        Ok(n) if n > 0 => buf.as_slice()[..n].to_vec(),
        _ => Vec::new(),
    }
}

async fn reply(s: &TcpStream, bytes: &[u8]) {
    let _ = s.send_all(Buf::from_vec(bytes.to_vec())).await;
}

/// A server that counts its connections and does nothing else.
fn counting(count: Arc<AtomicUsize>) -> SocketAddr {
    serve(move |_s| {
        count.fetch_add(1, Ordering::SeqCst);
        async {}
    })
}

/// Waits until `cond` holds, for at most `limit`; panics with `what` otherwise.
async fn until(limit: Duration, cond: impl Fn() -> bool, what: &str) {
    let t = Instant::now();
    while !cond() {
        assert!(t.elapsed() < limit, "{what}");
        rt::sleep(Duration::from_millis(5)).await;
    }
}

/// What a server got, once it has come.
async fn got(rx: &Receiver<Vec<u8>>) -> Vec<u8> {
    let t = Instant::now();
    loop {
        if let Ok(v) = rx.try_recv() {
            return v;
        }
        assert!(t.elapsed() < Duration::from_secs(5), "the server got nothing");
        rt::sleep(Duration::from_millis(5)).await;
    }
}

/// The server at `addr` stays up for `for_`, checked every 5 ms.
async fn stays_up(pool: &Pool, for_: Duration) {
    let t = Instant::now();
    while t.elapsed() < for_ {
        assert!(pool.servers()[0].is_up(), "the server went down");
        rt::sleep(Duration::from_millis(5)).await;
    }
}

/// Builds the servers and the check with `setup` inside the runtime, then runs the check against
/// the server at the address it gives until that server is down. Returns the time that took and the
/// logged lines.
fn until_down(setup: impl FnOnce() -> (SocketAddr, CheckParams)) -> (Duration, Vec<String>) {
    let (took, lines) = rt::note::capture(|| {
        rt::block_on(async {
            let (addr, p) = setup();
            let pool = Pool::new(vec![(addr, 1, false)], Algo::RoundRobin);
            rt::spawn(check_all(&pool, p));
            let t = Instant::now();
            until(Duration::from_secs(3), || !pool.servers()[0].is_up(), "the check must fail").await;
            t.elapsed()
        })
    });
    (took, lines)
}

fn failed_with(lines: &[String], reason: &str) -> bool {
    lines.iter().any(|l| l.contains("failed, reason:") && l.contains(reason))
}

#[test]
fn both_connections_are_made_and_the_check_passes_when_both_pass() {
    let (a, b) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    rt::block_on(async {
        let addr_a = counting(a.clone());
        let addr_b = counting(b.clone());
        let p = check(HealthCheck { then: vec![link(port(addr_b), HealthCheck::tcp())], ..HealthCheck::tcp() });
        let pool = Pool::new(vec![(addr_a, 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, p));
        until(Duration::from_secs(3), || b.load(Ordering::SeqCst) > 0, "the second connection was never made").await;
        assert!(a.load(Ordering::SeqCst) > 0, "the first connection was made");
        stays_up(&pool, Duration::from_millis(100)).await;
    });
}

#[test]
fn a_failing_second_connection_takes_the_server_down_with_its_own_reason() {
    // The second server says a banner that is not the one wanted, then closes.
    let (_, lines) = until_down(|| {
        let a = counting(Arc::new(AtomicUsize::new(0)));
        let b = serve(|s| async move { reply(&s, b"BYE\r\n").await });
        (a, check(HealthCheck { then: vec![link(port(b), steps(vec![expect(b"HELLO")]))], ..HealthCheck::tcp() }))
    });
    assert!(failed_with(&lines, "reason: Layer4 closed before the expected reply"), "{lines:?}");
}

#[test]
fn a_second_connection_to_a_closed_port_is_a_layer4_failure() {
    let (_, lines) = until_down(|| {
        let a = counting(Arc::new(AtomicUsize::new(0)));
        (a, check(HealthCheck { then: vec![link(closed_port(), HealthCheck::tcp())], ..HealthCheck::tcp() }))
    });
    assert!(failed_with(&lines, "reason: Layer4 connection problem"), "{lines:?}");
}

#[test]
fn the_steps_of_a_second_connection_send_and_expect_on_that_connection() {
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    rt::block_on(async {
        let a = counting(Arc::new(AtomicUsize::new(0)));
        let b = serve(move |s| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(first_bytes(&s).await);
                reply(&s, b"+PONG\r\n").await;
            }
        });
        let probe = steps(vec![TcpStep::Send(b"PING\r\n".to_vec()), expect(b"+PONG")]);
        let p = check(HealthCheck { then: vec![link(port(b), probe)], ..HealthCheck::tcp() });
        let pool = Pool::new(vec![(a, 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, p));
        assert_eq!(got(&rx).await, b"PING\r\n");
        stays_up(&pool, Duration::from_millis(60)).await;
    });
}

#[test]
fn each_http_connection_asks_its_own_path_on_its_own_server() {
    let (tx_a, rx_a) = mpsc::channel::<Vec<u8>>();
    let (tx_b, rx_b) = mpsc::channel::<Vec<u8>>();
    let ok = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
    rt::block_on(async {
        let a = serve(move |s| {
            let tx = tx_a.clone();
            async move {
                let _ = tx.send(first_bytes(&s).await);
                reply(&s, ok).await;
            }
        });
        let b = serve(move |s| {
            let tx = tx_b.clone();
            async move {
                let _ = tx.send(first_bytes(&s).await);
                reply(&s, ok).await;
            }
        });
        let one = HealthCheck { kind: CheckKind::Http, path: Some("/one".into()), ..HealthCheck::default() };
        let two = HealthCheck { path: Some("/two".into()), ..one.clone() };
        let p = check(HealthCheck { then: vec![link(port(b), two)], ..one });
        let pool = Pool::new(vec![(a, 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, p));
        let first = got(&rx_a).await;
        let second = got(&rx_b).await;
        assert!(first.starts_with(b"GET /one "), "{}", String::from_utf8_lossy(&first));
        assert!(second.starts_with(b"GET /two "), "{}", String::from_utf8_lossy(&second));
        stays_up(&pool, Duration::from_millis(60)).await;
    });
}

#[test]
fn a_server_that_closes_in_the_middle_of_a_connection_fails_the_check() {
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    // Reads the first send, then closes without the expected reply.
    let (_, lines) = until_down(move || {
        let a = counting(Arc::new(AtomicUsize::new(0)));
        let b = serve(move |s| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(first_bytes(&s).await);
            }
        });
        let probe = steps(vec![TcpStep::Send(b"HELLO\r\n".to_vec()), expect(b"+OK")]);
        (a, check(HealthCheck { then: vec![link(port(b), probe)], ..HealthCheck::tcp() }))
    });
    assert_eq!(rx.try_recv().expect("the second connection got its send"), b"HELLO\r\n");
    assert!(failed_with(&lines, "reason: Layer4 closed before the expected reply"), "{lines:?}");
}

#[test]
fn a_late_reply_on_a_later_connection_hits_the_check_timeout() {
    // Replies after two seconds: the check must give up at its timeout, not wait for the reply.
    let (took, lines) = until_down(|| {
        let a = counting(Arc::new(AtomicUsize::new(0)));
        let b = serve(|s| async move {
            let _ = first_bytes(&s).await;
            rt::sleep(Duration::from_secs(2)).await;
            reply(&s, b"+OK\r\n").await;
        });
        let probe = steps(vec![TcpStep::Send(b"HI\r\n".to_vec()), expect(b"+OK")]);
        let p = check(HealthCheck { then: vec![link(port(b), probe)], ..HealthCheck::tcp() });
        (a, CheckParams { timeout: Duration::from_millis(300), ..p })
    });
    assert!(failed_with(&lines, "reason: Layer7 timeout"), "{lines:?}");
    assert!(took < Duration::from_millis(1500), "the check waited for the late reply: {took:?}");
}

#[test]
fn every_connection_in_time_but_not_all_of_them_together_hits_the_one_timeout() {
    // Each server answers after 200 ms: each connection is within the 300 ms, the check is not.
    let slow = |s: TcpStream| async move {
        let _ = first_bytes(&s).await;
        rt::sleep(Duration::from_millis(200)).await;
        reply(&s, b"+OK\r\n").await;
    };
    let (_, lines) = until_down(move || {
        let a = serve(slow);
        let b = serve(slow);
        let own = steps(vec![TcpStep::Send(b"HI\r\n".to_vec()), expect(b"+OK")]);
        let p = check(HealthCheck { then: vec![link(port(b), own.clone())], ..own });
        (a, CheckParams { timeout: Duration::from_millis(300), ..p })
    });
    assert!(failed_with(&lines, "reason: Layer7 timeout"), "{lines:?}");
}

#[test]
fn an_endless_reply_on_a_later_connection_hits_the_read_limit() {
    // Writes 1 KiB chunks until the client goes away.
    let (_, lines) = until_down(|| {
        let a = counting(Arc::new(AtomicUsize::new(0)));
        let b = serve(|s| async move {
            let _ = first_bytes(&s).await;
            let chunk = vec![b'x'; 1024];
            while s.send_all(Buf::from_vec(chunk.clone())).await.0.is_ok() {}
        });
        let probe = steps(vec![TcpStep::Send(b"HI\r\n".to_vec()), expect(b"+OK")]);
        (a, check(HealthCheck { then: vec![link(port(b), probe)], ..HealthCheck::tcp() }))
    });
    assert!(failed_with(&lines, "no match within 16 KiB"), "{lines:?}");
}

#[test]
fn the_comment_of_a_failed_connection_is_in_its_reason() {
    let (_, lines) = until_down(|| {
        let a = counting(Arc::new(AtomicUsize::new(0)));
        let l = LinkConnect { port: Some(closed_port()), comment: Some("second port".into()), ..LinkConnect::default() };
        (a, check(HealthCheck { then: vec![CheckLink { connect: l, probe: HealthCheck::tcp() }], ..HealthCheck::tcp() }))
    });
    assert!(failed_with(&lines, "Layer4 connection problem") && lines.iter().any(|l| l.contains("comment: second port")), "{lines:?}");
}

#[test]
fn the_comment_of_a_failed_first_connection_is_in_its_reason() {
    let (_, lines) = until_down(|| {
        let a = counting(Arc::new(AtomicUsize::new(0)));
        (a, check(HealthCheck { port: Some(closed_port()), comment: Some("first port".into()), ..HealthCheck::tcp() }))
    });
    assert!(failed_with(&lines, "Layer4 connection problem") && lines.iter().any(|l| l.contains("comment: first port")), "{lines:?}");
}

#[test]
fn alpn_on_a_link_is_refused_without_tls_and_http1_with_a_grpc_probe() {
    // (What is offered on the wire is tested in uniproxy-http, `health_connection`.)
    let src = "tcp:\n  - listen: \":5432\"\n    health: {then: [{connect: {alpn: h2}}]}\n    to: 10.0.0.1:80\n";
    let pool = uniproxy_config::from_yaml(src, "t.yaml").unwrap().tcp.remove(0).pool;
    let acls = AclSet::new();
    let mut checks = ChecksBuilder::new(&pool.health, &pool.backend_tls, &acls).unwrap();
    assert!(checks.add(&pool.backends[0], 1, &mut TlsBuilder::new(None)).unwrap_err().contains("alpn needs TLS"));
    let grpc = HealthCheck {
        kind: CheckKind::Grpc { service: String::new() },
        then: vec![CheckLink { connect: LinkConnect { alpn: Some("http/1.1".into()), ..LinkConnect::default() }, probe: HealthCheck::tcp() }],
        ..HealthCheck::tcp()
    };
    assert!(CheckParams::compile(&grpc, &AclSet::new()).is_err());
}

/// The pool of one route whose config is `src`, built the way the server builds its checks: from
/// the decoded `health`, through the checks of its servers. Its checks run on this runtime.
fn route_pool(src: &str) -> Arc<Pool> {
    let l = uniproxy_config::from_yaml(src, "t.yaml").unwrap().tcp.remove(0);
    let acls = AclSet::new();
    let mut checks = ChecksBuilder::new(&l.pool.health, &l.pool.backend_tls, &acls).unwrap();
    let mut specs = Vec::new();
    for backend in &l.pool.backends {
        checks.add(backend, 1, &mut TlsBuilder::new(None)).unwrap();
        let uniproxy_config::model::Address::Ip(addr) = backend.addr else { panic!("{backend:?}") };
        specs.push(ServerSpec::of(backend, &l.pool.server_socket, Addrs::named(addr.to_string(), vec![addr]), None, Introduction::default()));
    }
    let pool = Pool::with_limits(specs, Algo::RoundRobin);
    rt::spawn(run_checks(pool.clone(), checks.done()));
    pool
}

/// The config of a route to `addr` whose health check is `health` (YAML lines under `health:`).
fn route_to(addr: SocketAddr, health: &str) -> String {
    format!("tcp:\n  - listen: \":5432\"\n    health:\n      every: 20ms\n      timeout: 500ms\n      rise: 1\n      fall: 1\n{health}    to:\n      - addr: \"{addr}\"\n")
}

#[test]
fn a_connection_written_in_yaml_is_made_by_the_check_of_the_route() {
    let (a, b) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    rt::block_on(async {
        let addr_a = counting(a.clone());
        let addr_b = counting(b.clone());
        let health = format!("      then:\n        - connect: {{port: {}}}\n", port(addr_b));
        let pool = route_pool(&route_to(addr_a, &health));
        until(Duration::from_secs(3), || b.load(Ordering::SeqCst) > 0, "the connection of the YAML was never made").await;
        assert!(a.load(Ordering::SeqCst) > 0, "the connection of the route was made");
        stays_up(&pool, Duration::from_millis(60)).await;
    });
}

#[test]
fn a_variable_set_on_one_connection_is_read_by_the_next() {
    // Connection 1 sets check.id; connection 2 sends it. The variables belong to the check run.
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    rt::block_on(async {
        let a = serve(|s| async move {
            let _ = first_bytes(&s).await;
            reply(&s, b"OK\r\n").await;
        });
        let b = serve(move |s| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(first_bytes(&s).await);
                reply(&s, b"OK\r\n").await;
            }
        });
        let health = format!(
            "      tcp:\n        - set_var: {{name: check.id, expr: \"str(abc)\"}}\n        - send_fmt: \"HI\\\\r\\\\n\"\n        - expect: {{string: \"OK\"}}\n      then:\n        - connect: {{port: {}}}\n          tcp:\n            - send_fmt: \"ID=%[var(check.id)]\\\\r\\\\n\"\n            - expect: {{string: \"OK\"}}\n",
            port(b)
        );
        let pool = route_pool(&route_to(a, &health));
        let got_b = got(&rx).await;
        assert!(got_b.starts_with(b"ID=abc"), "{}", String::from_utf8_lossy(&got_b));
        stays_up(&pool, Duration::from_millis(60)).await;
    });
}

#[test]
fn every_connection_of_a_check_names_the_backend_in_the_state_header() {
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    rt::block_on(async {
        let listen = |tx: mpsc::Sender<Vec<u8>>| {
            serve(move |s| {
                let tx = tx.clone();
                async move {
                    let _ = tx.send(first_bytes(&s).await);
                    reply(&s, b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").await;
                }
            })
        };
        let (a, b) = (listen(tx.clone()), listen(tx.clone()));
        let probe = |path: &str| HealthCheck { path: Some(path.into()), send_state: true, ..HealthCheck::default() };
        let health = HealthCheck { then: vec![link(port(b), probe("/two"))], ..probe("/one") };
        let backend = uniproxy_config::model::Backend::new(uniproxy_config::model::Address::Ip(a));
        let (acls, tls) = (AclSet::new(), uniproxy_config::model::BackendTls::default());
        let mut checks = ChecksBuilder::new(&health, &tls, &acls).unwrap();
        checks.backend("web");
        checks.add(&backend, 1, &mut TlsBuilder::new(None)).unwrap();
        rt::spawn(run_checks(Pool::new(vec![(a, 1, false)], Algo::RoundRobin), checks.done()));
        for path in ["/one", "/two"] {
            let asked = String::from_utf8(got(&rx).await).unwrap();
            assert!(asked.contains(path) && asked.contains("; name=web/"), "{asked}");
        }
    });
}
