//! Where the connections to a server come from (`server_socket`).

use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::Duration;

use uniproxy_acl::cond::AclSet;
use uniproxy_acl::ctx::{Ctx, TestCtx};
use uniproxy_core::announce::{Client, Introduction};
use uniproxy_core::health::{Checks, ChecksBuilder, run_checks};
use uniproxy_core::lb::{Addrs, Algo, Pool, Server, ServerSpec};
use uniproxy_core::upstream::{TlsBuilder, connect, connect_for};
use uniproxy_rt as rt;

const LIMIT: Duration = Duration::from_secs(2);

/// A server that is reached as the block `socket` says, and its listener.
fn server(socket: &str) -> (Arc<Server>, TcpListener) {
    let (pool, _, l) = checked(socket);
    (pool.servers()[0].clone(), l)
}

/// The same with the pool of the server and its checks.
fn checked(socket: &str) -> (Arc<Pool>, Checks, TcpListener) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let yaml = format!("tcp:\n  - listen: 127.0.0.1:1\n    to: \"{addr}\"\n    server_socket: {{ {socket} }}\n");
    let config = uniproxy_config::from_yaml(&yaml, "t.yaml").unwrap_or_else(|e| panic!("{yaml}\n{e:?}"));
    let t = &config.tcp[0];
    let acls = AclSet::new();
    let mut checks = ChecksBuilder::new(&t.pool.health, &t.pool.backend_tls, &acls).unwrap();
    checks.add(&t.pool.backends[0], 1, &mut TlsBuilder::new(None)).unwrap();
    let introduction = Introduction::compile(&t.pool.backends[0], &t.pool.backend_tls, &t.pool.server_socket, &acls).unwrap();
    let spec = ServerSpec::of(&t.pool.backends[0], &t.pool.server_socket, Addrs::named("app", vec![addr]), None, introduction);
    (Pool::with_limits(vec![spec], Algo::RoundRobin), checks.done(), l)
}

/// Where the server sees a connection for the client `src` come from, `known` being known of it.
fn seen(s: &Server, l: &TcpListener, src: &str, known: Option<&dyn Ctx>) -> Result<SocketAddr, String> {
    rt::block_on(async {
        let client = Client::new(src.parse().unwrap(), "127.0.0.1:80".parse().unwrap());
        let announced = s.introduction().announce(Some(client), known);
        let conn = connect_for(s, announced, LIMIT).await.map_err(|e| e.to_string())?;
        let from = l.accept().unwrap().1;
        drop(conn);
        Ok(from)
    })
}

/// A port of this machine that nobody has, and that the system gives to nobody who does not ask for it: the
/// tests beside this one open connections all the time.
fn free() -> SocketAddr {
    let first = std::process::id() as u16 % 10_000;
    let ports = (0..10_000).map(|i| 20_000 + (first + i) % 10_000);
    let mut addrs = ports.map(|port| SocketAddr::from(([127, 0, 0, 1], port)));
    addrs.find(|a| TcpListener::bind(a).is_ok()).expect("a free port")
}

#[test]
fn all_connections_come_from_the_source() {
    let source = free();
    let (s, l) = server(&format!("source: \"{source}\""));
    assert_eq!(seen(&s, &l, "10.0.0.1:1000", None), Ok(source));
}

/// The address of the client goes before the source.
#[test]
fn a_server_sees_the_client() {
    let client = free();
    let (s, l) = server("transparent: client, source: 192.0.2.1");
    assert!(s.introduction().is_masked() && !s.introduction().asks());
    assert_eq!(seen(&s, &l, &client.to_string(), None), Ok(client));

    let (s, l) = server("transparent: clientip, source: 192.0.2.1");
    let from = seen(&s, &l, &client.to_string(), None).unwrap();
    assert!(from.ip() == client.ip() && from.port() != client.port(), "{from}");
}

/// From our own address the server would take the client for one of its own network.
#[test]
fn a_client_without_an_address_gets_no_connection() {
    let none = "this client has no address to come from";
    for what in ["client", "clientip"] {
        let (s, l) = server(&format!("transparent: {what}"));
        let e = seen(&s, &l, "unix:/run/web.sock", None).unwrap_err();
        assert!(e.contains(none), "{e}");
    }
    let (s, l) = server("transparent: \"%[req.hdr_ip(x-real-ip)]\"");
    assert!(s.introduction().asks());
    let asked = |value: &str| {
        let known = TestCtx { headers: vec![("x-real-ip".into(), value.into())], ..TestCtx::default() };
        seen(&s, &l, "10.0.0.1:1000", Some(&known))
    };
    assert_eq!(asked("127.0.0.1").unwrap().ip().to_string(), "127.0.0.1");
    for wrong in ["", "somebody", "127.0.0.1 127.0.0.1"] {
        assert!(asked(wrong).unwrap_err().contains(none), "{wrong:?}");
    }
    assert!(seen(&s, &l, "10.0.0.1:1000", None).unwrap_err().contains(none));
}

/// Checks are for nobody: they come from the source.
#[test]
fn a_check_comes_from_the_source() {
    let source = free();
    let (pool, checks, l) = checked(&format!("transparent: clientip, source: \"{source}\""));
    let from = std::thread::spawn(move || l.accept().unwrap().1);
    rt::block_on(async {
        rt::spawn(run_checks(pool, checks));
        while !from.is_finished() {
            rt::sleep(Duration::from_millis(5)).await;
        }
    });
    assert_eq!(from.join().unwrap(), source);
}

#[test]
fn what_is_for_no_client_comes_from_the_source() {
    let source = free();
    let (s, l) = server(&format!("transparent: clientip, source: \"{source}\""));
    assert_eq!(s.introduction().announce(None, None), None);
    rt::block_on(async {
        let _conn = connect(&s, LIMIT).await.unwrap();
        assert_eq!(l.accept().unwrap().1, source);
    });
}
