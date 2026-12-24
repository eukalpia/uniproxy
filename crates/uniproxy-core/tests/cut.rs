//! Ending the sessions of a server: `on_marked_down`, `on_marked_up` and by hand.

use std::cell::RefCell;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::rc::Rc;
use std::sync::{Arc, mpsc};
use std::time::Duration;

use uniproxy_core::gate::{Gate, Global};
use uniproxy_core::cut::Why;
use uniproxy_core::lb::{AdminState, Algo, Pool, Server, ServerSpec};
use uniproxy_core::meter::Meter;
use uniproxy_core::tcp::{TcpProxyConfig, serve};
use uniproxy_core::upstream::connect;
use uniproxy_rt::{self as rt, AsyncStream, LocalAccept, TcpListener};

/// A server that says its `name` to every client, and then nothing until the client goes.
fn server(name: u8) -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            std::thread::spawn(move || {
                let _ = s.write_all(&[name]);
                let _ = s.read(&mut [0]);
            });
        }
    });
    addr
}

fn cfg() -> TcpProxyConfig {
    TcpProxyConfig {
            stick: None,
        connect_timeout: Duration::from_secs(2),
        queue_timeout: Duration::from_millis(50),
        patience: Duration::from_secs(30).into(),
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

/// Serves `pool` on a thread of its own. Returns the address, and how each client has ended.
fn proxy(pool: &Arc<Pool>) -> (SocketAddr, mpsc::Receiver<&'static str>) {
    let (pool, (tell, addr), (ended, ends)) = (pool.clone(), mpsc::channel(), mpsc::channel());
    std::thread::spawn(move || {
        rt::block_on(async move {
            let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
            tell.send(l.local_addr().unwrap()).unwrap();
            let journal = Rc::new(move |v: &uniproxy_core::visit::Visit| {
                let _ = ended.send(v.end);
            });
            serve(LocalAccept::Own(l), pool.picker(0), Rc::new(cfg()), Meter::default(), Some(journal)).await;
        })
    });
    (addr.recv().unwrap(), ends)
}

/// A client, and the name of the server it has got.
fn client(proxy: SocketAddr) -> (TcpStream, u8) {
    let mut s = TcpStream::connect(proxy).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut name = [0];
    s.read_exact(&mut name).unwrap();
    (s, name[0])
}

/// Whether the proxy closes the connection of a client that does nothing.
fn is_closed(mut s: &TcpStream) -> bool {
    matches!(s.read(&mut [0]), Ok(0))
}

fn is_open(mut s: &TcpStream) -> bool {
    s.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
    s.read(&mut [0]).is_err_and(|e| matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
}

const END: Duration = Duration::from_secs(5);

/// The clients are on two threads of the proxy, the change comes from a third.
#[test]
fn sessions_end_when_their_server_leaves_if_it_is_to_be_so() {
    let leave: [fn(&Server); 3] = [|s| s.set_up(false), |s| s.set_agent_up(false), |s| s.set_admin_state(AdminState::Maint)];
    for (i, leave) in leave.into_iter().enumerate() {
        let specs = [(b'a', true), (b'b', false)].map(|(name, cut_when_down)| ServerSpec { cut_when_down, ..ServerSpec::new(server(name)) });
        let pool = Pool::with_limits(specs.to_vec(), Algo::RoundRobin);
        let proxies = [proxy(&pool), proxy(&pool)];
        let clients: Vec<_> = proxies.iter().flat_map(|(at, _)| [client(*at), client(*at)]).collect();
        let of = |name| clients.iter().filter(move |(_, n)| *n == name).map(|(s, _)| s);
        assert_eq!((of(b'a').count(), of(b'b').count()), (2, 2));

        pool.servers()[0].set_admin_state(AdminState::Drain);
        assert!(of(b'a').all(is_open), "a server that drains keeps its sessions");
        pool.servers().iter().for_each(|s| leave(s));
        assert!(of(b'a').all(is_closed), "way {i}");
        assert!(of(b'b').all(is_open), "way {i}: not without the option");
        for (_, ends) in &proxies {
            assert_eq!(ends.recv_timeout(END), Ok("DD"));
        }
        assert_eq!(pool.servers()[0].active(), 0);
    }
}

#[test]
fn clients_leave_the_backup_server_when_a_better_one_is_back() {
    let main = ServerSpec { cut_backups_when_back: true, ..ServerSpec::new(server(b'm')) };
    let backup = ServerSpec { backup: true, cut_backups_when_back: true, ..ServerSpec::new(server(b'b')) };
    let pool = Pool::with_limits(vec![main, backup], Algo::RoundRobin);
    let (at, ends) = proxy(&pool);
    let [main, backup] = [0, 1].map(|i| pool.servers()[i].clone());

    main.set_up(false);
    let (on_backup, name) = client(at);
    assert_eq!(name, b'b');
    backup.set_admin_state(AdminState::Maint);
    backup.set_admin_state(AdminState::Ready);
    assert!(is_open(&on_backup), "the return of a backup server means nothing");
    main.set_weight(0);
    main.set_up(true);
    assert!(is_open(&on_backup), "the better one takes nobody yet");
    main.set_up(false);
    main.set_weight(1);
    main.set_up(true);
    on_backup.set_read_timeout(Some(END)).unwrap();
    assert!(is_closed(&on_backup));
    assert_eq!(ends.recv_timeout(END), Ok("UD"));
    assert_eq!(client(at).1, b'm');
}

#[test]
fn the_operator_can_end_the_sessions_of_a_server_that_goes_on() {
    let pool = Pool::with_limits(vec![ServerSpec::new(server(b'a'))], Algo::RoundRobin);
    let (at, ends) = proxy(&pool);
    let (old, _) = client(at);
    pool.servers()[0].end_sessions(Why::Killed);
    assert!(is_closed(&old));
    assert_eq!(ends.recv_timeout(END), Ok("KD"));
    let (new, _) = client(at);
    assert!(is_open(&new));
}

/// Two routes may name one address: a connection serves whoever uses it last, or several.
#[test]
fn a_connection_ends_with_the_server_that_uses_it() {
    rt::block_on(async {
        let at = server(b'a');
        let pool = Pool::with_limits(vec![ServerSpec::new(at), ServerSpec::new(at), ServerSpec::new(at)], Algo::RoundRobin);
        let [first, second, third] = [0, 1, 2].map(|i| pool.servers()[i].clone());
        let taken_over = connect(&first, END).await.unwrap();
        taken_over.serve(&second);
        let shared = connect(&first, END).await.unwrap();
        shared.serve_also(&third);

        let log = Rc::new(RefCell::new(Vec::new()));
        for (server, name) in [(&first, 1), (&third, 3), (&second, 2)] {
            server.end_sessions(Why::Killed);
            rt::sleep(Duration::from_millis(5)).await;
            log.borrow_mut().push((name, taken_over.fate().why().is_some(), shared.fate().why().is_some()));
        }
        assert_eq!(*log.borrow(), [(1, false, true), (3, false, true), (2, true, true)]);
        // What the server had said is still there; the end is an error, not an end of the data.
        let (got, buf) = taken_over.recv(rt::buf_pool().get()).await;
        let end = if got.is_ok() { taken_over.recv(buf).await.0 } else { got };
        assert_eq!(end.unwrap_err().kind(), std::io::ErrorKind::ConnectionReset);
    });
}
