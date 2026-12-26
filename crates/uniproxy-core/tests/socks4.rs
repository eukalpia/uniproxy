//! Servers behind a SOCKS4 proxy (`server_socket.socks4`).

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use uniproxy_acl::cond::AclSet;
use uniproxy_buf::Buf;
use uniproxy_core::announce::Introduction;
use uniproxy_core::health::{Checks, ChecksBuilder, run_checks};
use uniproxy_core::lb::{Addrs, Algo, Pool, ServerSpec};
use uniproxy_core::upstream::{TlsBuilder, connect};
use uniproxy_rt::{self as rt, AsyncStream};

/// Longer than anything here takes.
const LIMIT: Duration = Duration::from_secs(10);

/// A proxy that gives `answer` to every client, and tells what each has asked it for.
fn proxy(answer: &'static [u8]) -> (SocketAddr, Receiver<Vec<u8>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let (at, (tell, asked)) = (l.local_addr().unwrap(), channel());
    std::thread::spawn(move || {
        for client in l.incoming() {
            let mut client = client.unwrap();
            let mut request = Vec::new();
            let mut byte = [0];
            while (request.len() < 9 || request.last() != Some(&0)) && client.read_exact(&mut byte).is_ok() {
                request.push(byte[0]);
            }
            // (A check that has seen enough closes at once, and then there is nobody to tell.)
            let _ = client.write_all(answer).and_then(|()| client.shutdown(Shutdown::Write));
            if tell.send(request).is_err() {
                break;
            }
        }
    });
    (at, asked)
}

/// A server at `addr` that is reached as `more` says, and its checks.
fn server(addr: &str, more: &str) -> (Arc<Pool>, Checks) {
    let yaml = format!("tcp:\n  - listen: 127.0.0.1:1\n    to: \"{addr}\"\n{more}");
    let config = uniproxy_config::from_yaml(&yaml, "t.yaml").unwrap_or_else(|e| panic!("{yaml}\n{e:?}"));
    let t = &config.tcp[0];
    let acls = AclSet::new();
    let mut checks = ChecksBuilder::new(&t.pool.health, &t.pool.backend_tls, &acls).unwrap();
    checks.add(&t.pool.backends[0], 1, &mut TlsBuilder::new(None)).unwrap();
    let introduction = Introduction::compile(&t.pool.backends[0], &t.pool.backend_tls, &t.pool.server_socket, &acls).unwrap();
    let addrs = Addrs::named("app", vec![addr.parse().unwrap_or_else(|_| "[::1]:80".parse().unwrap())]);
    let spec = ServerSpec::of(&t.pool.backends[0], &t.pool.server_socket, addrs, None, introduction);
    (Pool::with_limits(vec![spec], Algo::RoundRobin), checks.done())
}

fn through(proxy: SocketAddr) -> String {
    format!("    server_socket: {{ socks4: \"{proxy}\" }}\n")
}

/// The request names the server, and what the server says at once, together with the answer of the
/// proxy, is for the client.
#[test]
fn the_proxy_is_told_of_the_server_and_then_out_of_the_way() {
    let (at, asked) = proxy(b"\0\x5a\x12\x34\x7f\0\0\x01hello");
    let (pool, _) = server("192.0.2.7:443", &through(at));
    rt::block_on(async {
        let conn = connect(&pool.servers()[0], LIMIT).await.unwrap();
        assert_eq!(conn.addr, "192.0.2.7:443".parse::<SocketAddr>().unwrap().into(), "the server, not the proxy");
        let mut said = Vec::new();
        loop {
            let (got, buf) = conn.recv(rt::buf_pool().get()).await;
            said.extend_from_slice(buf.as_slice());
            if got.unwrap() == 0 {
                break;
            }
        }
        assert_eq!(said, b"hello");
        let _ = conn.send_all(Buf::from_vec(b"bye".to_vec())).await;
    });
    assert_eq!(asked.recv().unwrap(), b"\x04\x01\x01\xbb\xc0\0\x02\x07uniproxy\0");
}

#[test]
fn a_proxy_that_does_not_connect_us_says_so_and_nothing_goes_past_it() {
    let failed = |answer, addr| {
        let (at, asked) = proxy(answer);
        let (pool, _) = server(addr, &through(at));
        let error = rt::block_on(async { connect(&pool.servers()[0], LIMIT).await.err().unwrap().to_string() });
        assert!(error.contains("SOCKS4"), "{error}");
        (error.replace(&at.to_string(), "it"), asked)
    };
    assert_eq!(failed(b"\0\x5b\0\0\0\0\0\0", "192.0.2.7:443").0, "SOCKS4 proxy it: it does not connect us to 192.0.2.7:443 (code 91)");
    assert!(failed(b"\0\x5a", "192.0.2.7:443").0.contains("without an answer"));
    assert!(failed(b"", "192.0.2.7:443").0.contains("without an answer"));
    assert!(failed(b"HTTP/1.1 400", "192.0.2.7:443").0.contains("not one of SOCKS4"));
    // An address that would mean something else to the proxy.
    let (error, asked) = failed(b"\0\x5a\0\0\0\0\0\0", "0.0.0.9:80");
    assert!(error.contains("0.0.0.9") && asked.try_recv().is_err(), "{error}");
    // A name that turned out to have an IPv6 address alone.
    let (error, asked) = failed(b"\0\x5a\0\0\0\0\0\0", "app.local:80");
    assert!(error.contains("IPv6") && asked.try_recv().is_err(), "{error}");
}

/// The server is a real one here, which a check that goes past the proxy reaches.
#[test]
fn checks_go_through_the_proxy_unless_they_are_told_not_to() {
    let real = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = real.local_addr().unwrap().to_string();
    let run = |health: &str, reached: &mut dyn FnMut() -> bool| {
        let (at, asked) = proxy(b"\0\x5a\0\0\0\0\0\0up\n");
        let (pool, checks) = server(&addr, &format!("{}    health: {{ every: 10ms, {health} }}\n", through(at)));
        rt::block_on(async {
            rt::spawn(run_checks(pool, checks));
            let began = rt::now();
            while !reached() && asked.try_recv().is_err() {
                assert!(rt::now() < began + LIMIT, "no check has come");
                rt::sleep(Duration::from_millis(5)).await;
            }
        });
        asked
    };
    real.set_nonblocking(true).unwrap();
    let reached = || real.accept().is_ok();
    run("socks4: true", &mut || false);
    run("fall: 3", &mut || false);
    assert!(!reached(), "nothing went past the proxy");

    let asked = run("socks4: false", &mut || {
        let came: Option<(TcpStream, _)> = real.accept().ok();
        came.is_some()
    });
    assert!(asked.try_recv().is_err(), "and now nothing goes through it");
}

/// So does the agent, which is on the machine of the server.
#[test]
fn an_agent_is_asked_through_the_proxy() {
    let (at, asked) = proxy(b"\0\x5a\0\0\0\0\0\0down\n");
    let agent = "    health: { every: 1h, agent: { port: 9999, inter: 10ms } }\n";
    let (pool, checks) = server("192.0.2.7:443", &format!("{}{agent}", through(at)));
    rt::block_on(async {
        rt::spawn(run_checks(pool.clone(), checks));
        let began = rt::now();
        while pool.servers()[0].is_up() {
            assert!(rt::now() < began + LIMIT, "the agent has not been heard");
            rt::sleep(Duration::from_millis(5)).await;
        }
    });
    let mut ports = asked.try_iter().map(|request| u16::from_be_bytes([request[2], request[3]]));
    assert!(ports.any(|port| port == 9999));
}
