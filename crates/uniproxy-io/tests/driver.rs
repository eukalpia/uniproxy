#![cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]

use std::io::{self, IoSlice, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use uniproxy_buf::{Buf, BufPool};
use uniproxy_io::sock::{self, ListenOpts};
use uniproxy_io::{ACCEPT_BATCH, Completion, DATAGRAM_BATCH, Driver, Op, Parting, Sock, Token};

const WAIT: Duration = Duration::from_secs(5);

/// Polls until `n` completions are collected or 5 s pass.
fn run_until(d: &mut Driver, n: usize) -> Vec<Completion> {
    let deadline = Instant::now() + WAIT;
    let mut out = Vec::new();
    while out.len() < n {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "timed out: got {} of {n} completions", out.len());
        d.poll(Some(left), &mut out).unwrap();
    }
    out
}

fn one(d: &mut Driver, token: Token) -> Op {
    let mut c = run_until(d, 1);
    assert_eq!(c.len(), 1, "expected exactly one completion");
    let c = c.pop().unwrap();
    assert_eq!(c.token, token);
    c.op
}

fn listener() -> (Sock, SocketAddr) {
    let l = sock::listen("127.0.0.1:0".parse().unwrap(), ListenOpts::default()).unwrap();
    let a = sock::local_addr(&l).unwrap();
    (l, a)
}

/// Accepted server-side socket plus the std client connected to it.
fn pair(d: &mut Driver) -> (Sock, TcpStream, Sock) {
    let (l, a) = listener();
    d.accept(&l, 1);
    let client = TcpStream::connect(a).unwrap();
    let Op::Accept(Ok(mut taken)) = one(d, 1) else { panic!("accept failed") };
    let (s, _) = taken.pop().unwrap();
    (s, client, l)
}

fn pool() -> BufPool {
    BufPool::new(16 * 1024, 16)
}

#[test]
fn accept_completes_with_peer_addr() {
    let mut d = Driver::new().unwrap();
    let (l, a) = listener();
    d.accept(&l, 1);
    let client = TcpStream::connect(a).unwrap();
    match one(&mut d, 1) {
        Op::Accept(Ok(taken)) => {
            let [(_, peer)] = &taken[..] else { panic!("one connection") };
            assert_eq!(*peer, client.local_addr().ok());
        }
        other => panic!("{other:?}"),
    }
}

/// A burst of connections is taken in a few turns of the loop, not one by one.
#[test]
fn waiting_connections_are_accepted_together() {
    let mut d = Driver::new().unwrap();
    let (l, a) = listener();
    let clients: Vec<_> = (0..ACCEPT_BATCH + 3).map(|_| TcpStream::connect(a).unwrap()).collect();
    let mut peers = Vec::new();
    for want in [ACCEPT_BATCH, 3] {
        d.accept(&l, 1);
        let Op::Accept(Ok(taken)) = one(&mut d, 1) else { panic!("accept failed") };
        assert_eq!(taken.len(), want);
        peers.extend(taken.iter().map(|t| t.1));
    }
    let want: Vec<_> = clients.iter().map(|c| c.local_addr().ok()).collect();
    assert_eq!(peers, want, "in the order in which they came");
}

#[test]
fn recv_fills_buf_and_commits() {
    let mut d = Driver::new().unwrap();
    let (s, mut client, _l) = pair(&mut d);
    d.recv(&s, pool().get(), 2);
    client.write_all(b"ping").unwrap();
    match one(&mut d, 2) {
        Op::Recv(Ok(4), buf) => assert_eq!(buf.as_slice(), b"ping"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn recv_appends_after_existing_data() {
    let mut d = Driver::new().unwrap();
    let (s, mut client, _l) = pair(&mut d);
    let mut b = pool().get();
    b.spare_mut()[..2].copy_from_slice(b"ab");
    b.commit(2);
    d.recv(&s, b, 2);
    client.write_all(b"cd").unwrap();
    match one(&mut d, 2) {
        Op::Recv(Ok(2), buf) => assert_eq!(buf.as_slice(), b"abcd"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn recv_into_full_buffer_is_an_error_not_eof() {
    let mut d = Driver::new().unwrap();
    let (s, _client, _l) = pair(&mut d);
    d.recv(&s, Buf::from_vec(b"full".to_vec()), 2);
    match one(&mut d, 2) {
        Op::Recv(Err(e), _) => assert_eq!(e.kind(), io::ErrorKind::InvalidInput),
        other => panic!("{other:?}"),
    }
}

#[test]
fn recv_returns_zero_on_eof() {
    let mut d = Driver::new().unwrap();
    let (s, client, _l) = pair(&mut d);
    drop(client);
    d.recv(&s, pool().get(), 2);
    assert!(matches!(one(&mut d, 2), Op::Recv(Ok(0), _)));
}

/// The read stops short of the room there is, and still it is not the end of what there is.
#[test]
fn the_end_that_came_with_the_data_is_not_missed() {
    let mut d = Driver::new().unwrap();
    let (s, mut client, _l) = pair(&mut d);
    // Registered, and waiting for an event: the data and the end come in one.
    d.recv(&s, pool().get(), 7);
    d.poll(Some(Duration::ZERO), &mut Vec::new()).unwrap();
    client.write_all(b"last").unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    std::thread::sleep(Duration::from_millis(50));
    assert!(matches!(one(&mut d, 7), Op::Recv(Ok(4), _)));
    d.recv(&s, pool().get(), 8);
    assert!(matches!(one(&mut d, 8), Op::Recv(Ok(0), _)));
}

/// The kernel ends a read at urgent data, and says nothing more about what is behind it.
#[test]
fn what_follows_urgent_data_is_received() {
    use std::os::fd::AsRawFd;
    let mut d = Driver::new().unwrap();
    let (s, mut client, _l) = pair(&mut d);
    d.recv(&s, pool().get(), 7);
    d.poll(Some(Duration::ZERO), &mut Vec::new()).unwrap();
    client.write_all(b"ab").unwrap();
    // SAFETY: one byte is read from a valid buffer.
    let sent = unsafe { libc::send(client.as_raw_fd(), b"!".as_ptr().cast(), 1, libc::MSG_OOB) };
    assert_eq!(sent, 1);
    client.write_all(b"cd").unwrap();
    std::thread::sleep(Duration::from_millis(50));
    let mut got = Vec::new();
    let mut token = 7;
    while got.len() < 4 {
        let Op::Recv(Ok(n), b) = one(&mut d, token) else { panic!("recv failed") };
        assert!(n > 0);
        got.extend_from_slice(b.as_slice());
        token += 1;
        d.recv(&s, pool().get(), token);
    }
    assert_eq!(got, b"abcd");
}

#[test]
fn a_socket_that_is_full_takes_nothing_at_once_and_the_rest_later() {
    let mut d = Driver::new().unwrap();
    let (s, mut client, _l) = pair(&mut d);
    let (mut sent, mut token) = (0, 9);
    // The peer's side may take more a moment later: full is when nothing moves for a while.
    loop {
        while let Some(r) = d.send_now(&s, &[b'x'; 64 * 1024]) {
            sent += r.unwrap();
            assert!(sent < 1 << 30, "the socket never fills up");
        }
        d.send(&s, Buf::from_vec(b".".to_vec()), token);
        let mut out = Vec::new();
        d.poll(Some(Duration::from_millis(50)), &mut out).unwrap();
        if out.is_empty() {
            break;
        }
        (sent, token) = (sent + 1, token + 1);
    }
    let reader = std::thread::spawn(move || {
        let mut all = Vec::new();
        client.read_to_end(&mut all).unwrap();
        all
    });
    assert!(matches!(one(&mut d, token), Op::Send(Ok(1), _)));
    d.deregister(&s);
    drop(s);
    let all = reader.join().unwrap();
    assert_eq!((all.len(), all.last()), (sent + 1, Some(&b'.')));
}

/// What lies in several places arrives in order, however little the socket takes at a time, and
/// also when there are more places than one system call may name.
#[test]
fn parts_are_sent_one_after_another() {
    let mut d = Driver::new().unwrap();
    let (s, mut client, _l) = pair(&mut d);
    let all: Vec<u8> = (0..6_000_000u32).map(|i| (i % 251) as u8).collect();
    let want = all.clone();
    let reader = std::thread::spawn(move || {
        let mut got = Vec::new();
        client.read_to_end(&mut got).unwrap();
        got
    });
    let (mut at, mut waited) = (0, 0);
    while at < all.len() {
        let parts: Vec<IoSlice<'_>> = all[at..].chunks(1500).map(IoSlice::new).collect();
        match d.send_parts_now(&s, &parts) {
            Some(n) => at += n.unwrap(),
            None => {
                waited += 1;
                d.send(&s, Buf::from_vec(vec![all[at]]), waited);
                assert!(matches!(one(&mut d, waited), Op::Send(Ok(1), _)));
                at += 1;
            }
        }
    }
    assert_eq!(d.send_parts_now(&s, &[]).unwrap().unwrap(), 0);
    d.deregister(&s);
    drop(s);
    assert!(reader.join().unwrap() == want, "the parts arrived in another order");
}

/// The first connection with TCP fast open has no cookie yet: the data has to wait.
#[cfg(target_os = "linux")]
#[test]
fn fast_open_without_a_cookie_sends_after_the_handshake() {
    let mut d = Driver::new().unwrap();
    let (l, a) = listener();
    let s = uniproxy_io::connect::socket_for(a.into(), &uniproxy_io::ConnectOpts { tfo: true, ..Default::default() }).unwrap();
    d.connect(&s, a.into(), 1);
    assert!(matches!(one(&mut d, 1), Op::Connect(Ok(()))));
    match d.send_now(&s, b"hi") {
        Some(r) => assert_eq!(r.unwrap(), 2),
        None => {
            d.send(&s, Buf::from_vec(b"hi".to_vec()), 2);
            assert!(matches!(one(&mut d, 2), Op::Send(Ok(2), _)));
        }
    }
    d.accept(&l, 3);
    let Op::Accept(Ok(mut taken)) = one(&mut d, 3) else { panic!("accept failed") };
    let (peer, _) = taken.pop().unwrap();
    d.recv(&peer, pool().get(), 4);
    assert!(matches!(one(&mut d, 4), Op::Recv(Ok(2), b) if b.as_slice() == b"hi"));
}

#[test]
fn send_reports_bytes_written() {
    let mut d = Driver::new().unwrap();
    let (s, mut client, _l) = pair(&mut d);
    d.send(&s, Buf::from_vec(b"pong".to_vec()), 3);
    assert!(matches!(one(&mut d, 3), Op::Send(Ok(4), _)));
    let mut got = [0u8; 4];
    client.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"pong");
}

#[test]
fn large_send_is_partial_or_full_never_more() {
    let mut d = Driver::new().unwrap();
    let (s, _client, _l) = pair(&mut d);
    let size = 8 << 20;
    d.send(&s, Buf::from_vec(vec![7u8; size]), 3);
    match one(&mut d, 3) {
        Op::Send(Ok(n), buf) => {
            assert!(n > 0 && n <= size, "n = {n}");
            assert_eq!(buf.len(), size, "driver must not advance the buffer");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn send_waits_for_writability_then_completes() {
    let mut d = Driver::new().unwrap();
    let (s, mut client, _l) = pair(&mut d);
    // Fill the socket until a send would block.
    let mut sent = 0usize;
    loop {
        d.send(&s, Buf::from_vec(vec![1u8; 1 << 20]), 10);
        let mut out = Vec::new();
        d.poll(Some(Duration::from_millis(200)), &mut out).unwrap();
        match out.pop() {
            Some(Completion { op: Op::Send(Ok(n), _), .. }) => sent += n,
            Some(c) => panic!("{c:?}"),
            None => break, // pending: socket is full
        }
    }
    // Drain the peer in another thread; the pending send must now finish.
    let reader = std::thread::spawn(move || {
        let mut buf = vec![0u8; 1 << 20];
        let mut total = 0usize;
        while let Ok(n) = client.read(&mut buf) {
            if n == 0 {
                break;
            }
            total += n;
        }
        total
    });
    let Op::Send(Ok(n), _) = one(&mut d, 10) else { panic!("send failed") };
    sent += n;
    d.deregister(&s);
    drop(s);
    assert_eq!(reader.join().unwrap(), sent);
}

#[test]
fn concurrent_recv_and_send_on_same_socket() {
    let mut d = Driver::new().unwrap();
    let (s, mut client, _l) = pair(&mut d);
    d.recv(&s, pool().get(), 1);
    d.send(&s, Buf::from_vec(b"out".to_vec()), 2);
    client.write_all(b"in").unwrap();
    let mut c = run_until(&mut d, 2);
    c.sort_by_key(|c| c.token);
    assert!(matches!(&c[0].op, Op::Recv(Ok(2), b) if b.as_slice() == b"in"));
    assert!(matches!(&c[1].op, Op::Send(Ok(3), _)));
    let mut got = [0u8; 3];
    client.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"out");
}

#[test]
fn connect_succeeds_to_listener() {
    let mut d = Driver::new().unwrap();
    let (_l, a) = listener();
    let c = sock::tcp_for(&a).unwrap();
    d.connect(&c, a.into(), 5);
    assert!(matches!(one(&mut d, 5), Op::Connect(Ok(()))));
}

#[test]
fn connect_then_send_reaches_peer() {
    let mut d = Driver::new().unwrap();
    let (l, a) = listener();
    let c = sock::tcp_for(&a).unwrap();
    d.connect(&c, a.into(), 5);
    assert!(matches!(one(&mut d, 5), Op::Connect(Ok(()))));
    d.accept(&l, 6);
    let Op::Accept(Ok(mut taken)) = one(&mut d, 6) else { panic!() };
    let (srv, _) = taken.pop().unwrap();
    d.send(&c, Buf::from_vec(b"hi".to_vec()), 7);
    assert!(matches!(one(&mut d, 7), Op::Send(Ok(2), _)));
    d.recv(&srv, pool().get(), 8);
    assert!(matches!(one(&mut d, 8), Op::Recv(Ok(2), b) if b.as_slice() == b"hi"));
}

#[test]
fn connect_to_closed_port_is_refused() {
    let mut d = Driver::new().unwrap();
    let a = {
        let (_l, a) = listener();
        a
    };
    let c = sock::tcp_for(&a).unwrap();
    d.connect(&c, a.into(), 5);
    match one(&mut d, 5) {
        Op::Connect(Err(e)) => assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused),
        other => panic!("{other:?}"),
    }
}

#[test]
fn send_to_reset_peer_errors_without_sigpipe() {
    let mut d = Driver::new().unwrap();
    let (s, client, _l) = pair(&mut d);
    // SO_LINGER 0 makes close() send RST.
    let sock2 = socket2_linger_zero(client);
    drop(sock2);
    std::thread::sleep(Duration::from_millis(50));
    let mut saw_err = false;
    for i in 0..50 {
        d.send(&s, Buf::from_vec(vec![0u8; 64 * 1024]), 100 + i);
        match one(&mut d, 100 + i) {
            Op::Send(Err(_), _) => {
                saw_err = true;
                break;
            }
            Op::Send(Ok(_), _) => {}
            other => panic!("{other:?}"),
        }
    }
    assert!(saw_err, "send to a reset peer never failed");
}

fn socket2_linger_zero(s: TcpStream) -> TcpStream {
    use std::os::fd::AsRawFd;
    let l = libc::linger { l_onoff: 1, l_linger: 0 };
    let r = unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            &l as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        )
    };
    assert_eq!(r, 0);
    s
}

#[test]
fn cancelled_recv_produces_no_completion_and_loses_no_data() {
    let mut d = Driver::new().unwrap();
    let (s, mut client, _l) = pair(&mut d);
    d.recv(&s, pool().get(), 7);
    d.cancel(&s, 7);
    client.write_all(b"data").unwrap();
    let mut out = Vec::new();
    d.poll(Some(Duration::from_millis(200)), &mut out).unwrap();
    assert!(out.iter().all(|c| c.token != 7), "{out:?}");
    // The bytes are still in the socket for the next recv.
    d.recv(&s, pool().get(), 8);
    assert!(matches!(one(&mut d, 8), Op::Recv(Ok(4), b) if b.as_slice() == b"data"));
}

#[test]
fn cancel_unknown_token_is_harmless() {
    let mut d = Driver::new().unwrap();
    let (s, _client, _l) = pair(&mut d);
    d.cancel(&s, 12345);
    let mut out = Vec::new();
    d.poll(Some(Duration::ZERO), &mut out).unwrap();
    assert!(out.is_empty());
}

#[test]
fn deregister_drops_pending_ops_and_fd_reuse_gets_no_stale_events() {
    let mut d = Driver::new().unwrap();
    let (s, mut client, _l) = pair(&mut d);
    d.recv(&s, pool().get(), 1);
    d.deregister(&s);
    drop(s);
    // A new socket very likely reuses the same fd number.
    let (s2, _client2, _l2) = pair(&mut d);
    client.write_all(b"x").ok();
    let mut out = Vec::new();
    d.poll(Some(Duration::from_millis(200)), &mut out).unwrap();
    assert!(out.is_empty(), "stale completion: {out:?}");
    d.deregister(&s2);
}

#[test]
fn notifier_wakes_poll_from_other_thread() {
    let mut d = Driver::new().unwrap();
    let n = d.notifier();
    let t = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        n.notify();
    });
    let start = Instant::now();
    let mut out = Vec::new();
    d.poll(Some(Duration::from_secs(10)), &mut out).unwrap();
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(out.is_empty());
    t.join().unwrap();
}

#[test]
fn notify_before_poll_is_not_lost() {
    let mut d = Driver::new().unwrap();
    d.notifier().notify();
    let start = Instant::now();
    let mut out = Vec::new();
    d.poll(Some(Duration::from_secs(10)), &mut out).unwrap();
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[test]
fn poll_timeout_is_respected() {
    let mut d = Driver::new().unwrap();
    let start = Instant::now();
    let mut out = Vec::new();
    d.poll(Some(Duration::from_millis(50)), &mut out).unwrap();
    let e = start.elapsed();
    assert!(e >= Duration::from_millis(45) && e < Duration::from_secs(1), "{e:?}");
}

#[test]
fn a_connection_ended_by_its_key_fails_for_its_reader_and_is_over_for_the_peer() {
    let mut d = Driver::new().unwrap();
    let (s, mut client, _l) = pair(&mut d);
    let key = d.key_of(&s);
    d.recv(&s, pool().get(), 2);
    let mut out = Vec::new();
    d.poll(Some(Duration::ZERO), &mut out).unwrap();
    assert!(out.is_empty(), "the client is silent");

    assert!(d.part(key, Parting::Close));
    let failed = |op| matches!(op, Op::Recv(Err(e), _) if e.kind() == io::ErrorKind::ConnectionAborted);
    assert!(failed(one(&mut d, 2)), "whoever waited hears of it");
    d.recv(&s, pool().get(), 3);
    assert!(failed(one(&mut d, 3)), "and whoever asks later");
    assert_eq!(client.read(&mut [0]).unwrap(), 0);
}

#[test]
fn the_end_of_the_peer_is_told_while_what_it_sent_is_not_read() {
    let mut d = Driver::new().unwrap();
    let (s, mut client, _l) = pair(&mut d);
    let key = d.key_of(&s);
    d.leaves(key, 2);
    client.write_all(b"last words").unwrap();
    let mut out = Vec::new();
    d.poll(Some(Duration::from_millis(50)), &mut out).unwrap();
    assert!(out.is_empty() && !d.has_left(&s), "words are no end");
    // Our own end is none of the peer's.
    sock::shutdown_write(&s).unwrap();
    d.poll(Some(Duration::from_millis(50)), &mut out).unwrap();
    assert!(out.is_empty() && !d.has_left(&s), "it can still send");

    client.shutdown(std::net::Shutdown::Write).unwrap();
    assert!(matches!(one(&mut d, 2), Op::Left));
    assert!(d.has_left(&s));
    d.recv(&s, pool().get(), 3);
    let Op::Recv(Ok(10), b) = one(&mut d, 3) else { panic!("the words are still there") };
    assert_eq!(b.as_slice(), b"last words");
    // Also for those who ask later, and for a socket that is not there any more.
    d.leaves(key, 4);
    assert!(matches!(one(&mut d, 4), Op::Left));
    d.deregister(&s);
    d.leaves(key, 5);
    assert!(matches!(one(&mut d, 5), Op::Left));
}

#[test]
fn a_connection_that_breaks_is_an_end_and_who_does_not_care_is_not_told() {
    let mut d = Driver::new().unwrap();
    let (s, client, _l) = pair(&mut d);
    let (other, other_client, _l) = pair(&mut d);
    let (key, others) = (d.key_of(&s), d.key_of(&other));
    d.leaves(key, 2);
    d.leaves(others, 3);
    d.never_mind(others, 3);
    drop(other_client);
    drop(socket2_linger_zero(client)); // a reset
    assert!(matches!(one(&mut d, 2), Op::Left));
    let mut out = Vec::new();
    d.poll(Some(Duration::from_millis(50)), &mut out).unwrap();
    assert!(out.is_empty(), "{out:?}");
    assert!(d.has_left(&other));
}

/// The system gives the lowest free number to the next socket: it must not be taken for the old.
#[test]
fn the_key_of_a_closed_socket_names_no_other_one() {
    let mut d = Driver::new().unwrap();
    let (s, _client, l) = pair(&mut d);
    let old = d.key_of(&s);
    d.deregister(&s);
    assert!(!d.part(old, Parting::Close), "it is not registered");
    drop(s);

    d.accept(&l, 2);
    let mut client = TcpStream::connect(sock::local_addr(&l).unwrap()).unwrap();
    let Op::Accept(Ok(mut taken)) = one(&mut d, 2) else { panic!("accept failed") };
    let (s, _) = taken.pop().unwrap();
    let new = d.key_of(&s);
    assert!(new != old && !d.part(old, Parting::Close));
    client.write_all(b"x").unwrap();
    d.recv(&s, pool().get(), 3);
    assert!(matches!(one(&mut d, 3), Op::Recv(Ok(1), _)), "the new one goes on");
}

#[test]
fn datagrams_come_in_one_go_with_their_senders() {
    let mut d = Driver::new().unwrap();
    let s = sock::udp_at(&"127.0.0.1:0".parse().unwrap(), true).unwrap();
    let at = sock::local_addr(&s).unwrap();
    let (a, b) = (std::net::UdpSocket::bind("127.0.0.1:0").unwrap(), std::net::UdpSocket::bind("127.0.0.1:0").unwrap());
    a.send_to(b"one", at).unwrap();
    b.send_to(b"", at).unwrap();
    a.send_to(b"longer than that", at).unwrap();
    // What is sent on the loopback is there at once, but not everywhere in the same moment.
    std::thread::sleep(Duration::from_millis(50));
    d.recv_datagrams(&s, pool().get(), 6, 1);
    let Op::Datagrams(Ok(taken), buf) = one(&mut d, 1) else { panic!("no datagrams") };
    let (a, b) = (a.local_addr().ok(), b.local_addr().ok());
    assert_eq!(taken, [(3, a), (0, b), (6, a)]);
    assert_eq!(buf.as_slice(), b"onelonger");

    // The next receive waits for the next datagram.
    d.recv_datagrams(&s, buf, 6, 2);
    let mut none = Vec::new();
    d.poll(Some(Duration::from_millis(20)), &mut none).unwrap();
    assert!(none.is_empty());
    std::net::UdpSocket::bind("127.0.0.1:0").unwrap().send_to(b"two", at).unwrap();
    let Op::Datagrams(Ok(taken), buf) = one(&mut d, 2) else { panic!("no datagrams") };
    assert_eq!((taken.len(), buf.as_slice()), (1, &b"onelongertwo"[..]));
}

#[test]
fn datagrams_are_taken_while_there_is_room_and_no_longer_than_a_batch() {
    let mut d = Driver::new().unwrap();
    let s = sock::udp_at(&"127.0.0.1:0".parse().unwrap(), true).unwrap();
    let at = sock::local_addr(&s).unwrap();
    let from = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    for _ in 0..DATAGRAM_BATCH + 6 {
        from.send_to(b"1234", at).unwrap();
    }
    std::thread::sleep(Duration::from_millis(50));
    // 5 bytes must be free for each: there is room for two of four.
    d.recv_datagrams(&s, BufPool::new(10, 0).get(), 5, 1);
    let Op::Datagrams(Ok(taken), buf) = one(&mut d, 1) else { panic!("no datagrams") };
    assert_eq!((taken.len(), buf.len()), (2, 8));
    d.recv_datagrams(&s, pool().get(), 5, 2);
    let Op::Datagrams(Ok(taken), _) = one(&mut d, 2) else { panic!("no datagrams") };
    assert_eq!(taken.len(), DATAGRAM_BATCH);
    // The rest needs no new event.
    d.recv_datagrams(&s, pool().get(), 5, 3);
    let Op::Datagrams(Ok(taken), _) = one(&mut d, 3) else { panic!("no datagrams") };
    assert_eq!(taken.len(), 4);
    // A buffer without room is a mistake, not a wait.
    d.recv_datagrams(&s, buf, 5, 4);
    let Op::Datagrams(Err(e), _) = one(&mut d, 4) else { panic!("no error") };
    assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
}
