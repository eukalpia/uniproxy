//! The connections of clients as `show sess` sees them, and their end by `shutdown session`.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::rc::Rc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use uniproxy_core::gate::{Gate, Global};
use uniproxy_core::lb::{Algo, Pool};
use uniproxy_core::meter::Meter;
use uniproxy_core::sessions::{self, View, Which};
use uniproxy_core::tcp::{TcpProxyConfig, serve};
use uniproxy_rt::{self as rt, LocalAccept, TcpListener};

/// A server that repeats what it gets.
fn server() -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            std::thread::spawn(move || std::io::copy(&mut s.try_clone().unwrap(), &mut s));
        }
    });
    addr
}

struct Proxy {
    name: &'static str,
    addr: SocketAddr,
    /// The number of its server.
    server: u64,
    ends: mpsc::Receiver<&'static str>,
}

/// A TCP listener on a thread of its own. The tests run in one process, so its name is theirs
/// alone.
fn proxy(name: &'static str, accept_proxy: bool) -> Proxy {
    let ((tell, told), (ended, ends)) = (mpsc::channel(), mpsc::channel());
    let to = server();
    std::thread::spawn(move || {
        rt::block_on(async move {
            let pool = Pool::new(vec![(to, 1, false)], Algo::RoundRobin);
            let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
            tell.send((l.local_addr().unwrap(), pool.servers()[0].number())).unwrap();
            let cfg = TcpProxyConfig {
                    stick: None,
                connect_timeout: Duration::from_secs(2),
                queue_timeout: Duration::from_millis(50),
                patience: Duration::from_secs(30).into(),
                retries: 0,
                abort_on_close: false,
                accept_proxy,
                tls: None,
                gate: Gate::new(name, 100, Global::new(100)),
                proxy_header_timeout: Duration::from_secs(5),
                rules: None,
                server_opts: Default::default(),
            };
            let journal = Rc::new(move |v: &uniproxy_core::visit::Visit| {
                let _ = ended.send(v.end);
            });
            serve(LocalAccept::Own(l), pool.picker(0), Rc::new(cfg), Meter::default(), Some(journal)).await;
        })
    });
    let (addr, server) = told.recv().unwrap();
    Proxy { name, addr, server, ends }
}

impl Proxy {
    fn which(&self) -> Which {
        Which { frontend: Some(self.name.into()), ..Which::default() }
    }

    /// Its connections, once there are `n`.
    fn listed(&self, n: usize) -> Vec<View> {
        let since = Instant::now();
        loop {
            let (all, count) = rt::block_on(sessions::list(self.which(), 100));
            assert_eq!(all.len(), count);
            if count == n {
                return all;
            }
            assert!(since.elapsed() < Duration::from_secs(5), "{n} expected: {all:?}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// A client that has talked to the server.
fn client(proxy: &Proxy) -> TcpStream {
    let mut s = TcpStream::connect(proxy.addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(b"x").unwrap();
    s.read_exact(&mut [0]).unwrap();
    s
}

fn kill(id: u64) -> bool {
    rt::block_on(sessions::kill(id))
}

#[test]
fn a_connection_is_listed_with_its_client_and_server_until_it_ends() {
    let p = proxy("sessions-listed", false);
    assert!(p.listed(0).is_empty());
    let first = client(&p);
    let second = client(&p);
    let all = p.listed(2);
    let clients: Vec<SocketAddr> = all.iter().filter_map(|v| v.client.inet()).collect();
    assert_eq!(clients, [first.local_addr().unwrap(), second.local_addr().unwrap()], "the oldest first");
    assert!(all.iter().all(|v| v.frontend == p.name && v.server == Some(p.server)));
    assert_ne!(all[0].id, all[1].id);

    drop(first);
    assert_eq!(p.listed(1)[0].id, all[1].id);
    drop(second);
    p.listed(0);
}

#[test]
fn a_silent_connection_ends_at_once_when_it_is_killed_and_no_other_does() {
    let p = proxy("sessions-killed", false);
    let (mut victim, mut other) = (client(&p), client(&p));
    let ids: Vec<u64> = p.listed(2).iter().map(|v| v.id).collect();
    let since = Instant::now();
    assert!(kill(ids[0]));
    assert_eq!(victim.read(&mut [0]).unwrap(), 0);
    assert!(since.elapsed() < Duration::from_secs(2), "the server is silent too: nobody waits for it");
    assert_eq!(p.ends.recv_timeout(Duration::from_secs(5)), Ok("KD"));
    assert_eq!(p.listed(1)[0].id, ids[1]);
    other.write_all(b"y").unwrap();
    other.read_exact(&mut [0]).unwrap();

    // Its place may be taken by now, and its id names nothing.
    let _third = client(&p);
    assert!(!kill(ids[0]) && !kill(0) && !kill(u64::MAX));
    p.listed(2);
}

#[test]
fn a_client_that_keeps_its_proxy_header_back_can_be_killed_too() {
    let p = proxy("sessions-header", true);
    let mut s = TcpStream::connect(p.addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let v = &p.listed(1)[0];
    assert_eq!((v.client.inet(), v.server), (Some(s.local_addr().unwrap()), None));
    s.write_all(b"PROXY TCP4 192.0.2.7 192.0.2.1 5000 80\r\nx").unwrap();
    s.read_exact(&mut [0]).unwrap();
    assert_eq!(p.listed(1)[0].client, "192.0.2.7:5000".parse().unwrap(), "what the header says");

    let mut silent = TcpStream::connect(p.addr).unwrap();
    silent.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    assert!(kill(p.listed(2)[1].id));
    assert_eq!(silent.read(&mut [0]).unwrap(), 0);
}

#[test]
fn a_list_is_as_long_as_asked_for_and_says_how_many_there_are() {
    let p = proxy("sessions-many", false);
    let held: Vec<TcpStream> = (0..5).map(|_| client(&p)).collect();
    p.listed(5);
    let list = |which| rt::block_on(sessions::list(which, 2));
    let (some, count) = list(p.which());
    let clients: Vec<_> = some.iter().filter_map(|v| v.client.inet()).collect();
    assert_eq!((clients, count), (held[..2].iter().map(|s| s.local_addr().unwrap()).collect(), 5));

    assert_eq!(list(Which { servers: Some(vec![p.server]), ..Which::default() }).1, 5);
    assert_eq!(list(Which { servers: Some(vec![]), ..Which::default() }).1, 0);
    assert_eq!(list(Which { older: Some(Duration::from_secs(60)), ..p.which() }).1, 0);
    let (one, _) = list(Which { id: Some(some[1].id), ..Which::default() });
    assert_eq!(one.iter().map(|v| v.client).collect::<Vec<_>>(), [some[1].client]);
}
