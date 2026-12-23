//! The PROXY header sent to a server first on a connection made for it (`send-proxy`).

use std::io::Read;
use std::net::SocketAddr;
use std::time::Duration;

use uniproxy_core::announce::Client;
use uniproxy_core::lb::{Addrs, Algo, Pool, ServerSpec};
use uniproxy_core::tcp::SendProxy;
use uniproxy_core::upstream::{connect, connect_for};
use uniproxy_rt::{self as rt, AsyncStream};

const LIMIT: Duration = Duration::from_secs(2);

/// A plain listener on a fresh port that reads `n` bytes from the first connection, on a thread of
/// its own. `n` is given by a function of the port, which the header may carry.
fn reader(n: impl FnOnce(SocketAddr) -> usize) -> (SocketAddr, std::thread::JoinHandle<Vec<u8>>) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let n = n(addr);
    let h = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut got = vec![0; n];
        s.read_exact(&mut got).unwrap();
        got
    });
    (addr, h)
}

fn server(addr: SocketAddr, version: SendProxy) -> std::sync::Arc<uniproxy_core::lb::Server> {
    let spec = ServerSpec { send_proxy: version, ..ServerSpec::new(Addrs::named("app:80", vec![addr])) };
    Pool::with_limits(vec![spec], Algo::RoundRobin).servers()[0].clone()
}

#[test]
fn the_header_of_the_client_comes_before_the_first_payload() {
    let line = |addr: SocketAddr| format!("PROXY TCP4 10.0.0.1 127.0.0.1 1000 {}\r\n", addr.port());
    let (addr, h) = reader(|a| line(a).len() + 2);
    let line = line(addr);
    let client = Client { src: "10.0.0.1:1000".parse().unwrap(), dst: addr.into() };
    rt::block_on(async {
        let s = server(addr, SendProxy::V1);
        let c = connect_for(&s, Some(client), LIMIT).await.unwrap();
        assert_eq!(c.announced.map(|a| a.client), Some(Some(client)));
        let (r, _) = c.send_all(uniproxy_buf::Buf::from_vec(b"hi".to_vec())).await;
        r.unwrap();
    });
    let got = h.join().unwrap();
    assert_eq!(got, [line.as_bytes(), b"hi"].concat());
}

#[test]
fn a_connection_without_a_client_announces_local() {
    let (addr, h) = reader(|_| b"PROXY UNKNOWN\r\n".len());
    rt::block_on(async {
        let s = server(addr, SendProxy::V1);
        let c = connect(&s, LIMIT).await.unwrap();
        assert_eq!(c.announced.map(|a| a.client), Some(None));
    });
    assert_eq!(h.join().unwrap(), b"PROXY UNKNOWN\r\n");
}

#[test]
fn a_server_without_send_proxy_gets_no_header() {
    let (addr, h) = reader(|_| 2);
    rt::block_on(async {
        let s = server(addr, SendProxy::Off);
        let c = connect_for(&s, Some(Client { src: addr.into(), dst: addr.into() }), LIMIT).await.unwrap();
        assert_eq!(c.announced, None);
        let (r, _) = c.send_all(uniproxy_buf::Buf::from_vec(b"hi".to_vec())).await;
        r.unwrap();
    });
    assert_eq!(h.join().unwrap(), b"hi");
}
