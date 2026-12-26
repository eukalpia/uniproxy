//! Many datagrams at a time: their borders, where they were sent to, and where the answers come from.

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::os::fd::AsFd;
use std::time::{Duration, Instant};

use uniproxy_io::connect::{ConnectOpts, datagrams_to};
use uniproxy_io::datagrams::{self, Room, Way};
use uniproxy_io::sock::{self, ListenOpts, Sock};

fn listener(at: &str, v6only: bool) -> (Sock, SocketAddr) {
    let opts = ListenOpts { v6only: Some(v6only), ..ListenOpts::default() };
    let s = sock::udp_open(at.parse().unwrap(), 1, &opts).unwrap().remove(0);
    datagrams::take_in_pieces(&s, true);
    let addr = sock::local_addr(&s).unwrap();
    (s, addr)
}

fn client(at: &str) -> UdpSocket {
    let s = UdpSocket::bind(at).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s
}

/// The next `count` datagrams of `s`, each with who sent it and where to.
fn receive(s: &Sock, room: &mut Room, count: usize) -> Vec<(Vec<u8>, Option<SocketAddr>, Option<IpAddr>)> {
    let since = Instant::now();
    let mut all = Vec::new();
    while all.len() < count {
        match room.recv(s.as_fd()) {
            Ok((pieces, _)) => {
                for i in 0..pieces {
                    let got = room.get(i);
                    assert!(got.whole);
                    match got.bytes {
                        [] => all.push((Vec::new(), got.from, got.to)),
                        bytes => all.extend(bytes.chunks(got.each).map(|one| (one.to_vec(), got.from, got.to))),
                    }
                }
            }
            Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock),
        }
        assert!(since.elapsed() < Duration::from_secs(5), "{} of {count}", all.len());
    }
    all
}

#[test]
fn datagrams_keep_their_borders_and_tell_where_they_went() {
    for (at, from, only) in [("0.0.0.0:0", "127.0.0.1:0", true), ("[::]:0", "[::1]:0", true), ("[::]:0", "127.0.0.1:0", false)] {
        let (s, addr) = listener(at, only);
        let c = client(from);
        let to = SocketAddr::new(c.local_addr().unwrap().ip(), addr.port());
        // An empty one is a datagram as well.
        let sent: Vec<Vec<u8>> = [1, 0, 700, 700, 700, 3, 1400, 0].iter().zip(0u8..).map(|(len, i)| vec![i; *len]).collect();
        for one in &sent {
            c.send_to(one, to).unwrap();
        }
        let mut room = Room::default();
        let got = receive(&s, &mut room, sent.len());
        assert_eq!(got.iter().map(|(bytes, ..)| bytes.clone()).collect::<Vec<_>>(), sent);
        for (_, who, whereto) in &got {
            let who = who.unwrap();
            assert_eq!((who.ip().to_canonical(), who.port()), (to.ip(), c.local_addr().unwrap().port()));
            assert_eq!(whereto.unwrap().to_canonical(), to.ip(), "{at}");
        }
        // The answer comes from the address that the client has asked.
        let way = Way { to: got[0].1.unwrap(), from: got[0].2 };
        assert_eq!(datagrams::send(s.as_fd(), Some(way), b"answer", 6).map_err(|e| format!("{at} {way:?}: {e}")), Ok(1));
        let mut buf = [0; 16];
        assert_eq!(c.recv_from(&mut buf).unwrap(), (6, to));
    }
}

/// 127.0.0.2 belongs to every Linux.
#[cfg(target_os = "linux")]
#[test]
fn an_answer_comes_from_the_address_that_was_asked_and_no_other() {
    let (s, addr) = listener("0.0.0.0:0", true);
    let c = client("127.0.0.1:0");
    let to = SocketAddr::from(([127, 0, 0, 2], addr.port()));
    c.send_to(b"who", to).unwrap();
    let mut room = Room::default();
    let got = receive(&s, &mut room, 1);
    assert_eq!(got[0].2, Some(to.ip()));
    datagrams::send(s.as_fd(), Some(Way { to: got[0].1.unwrap(), from: got[0].2 }), b"me", 2).unwrap();
    assert_eq!(c.recv_from(&mut [0; 8]).unwrap(), (2, to));
}

#[test]
fn several_datagrams_go_out_one_by_one_for_the_receiver() {
    for (at, size) in [("127.0.0.1:0", 100), ("[::1]:0", 1200)] {
        let server = client(at);
        let s = datagrams_to(&server.local_addr().unwrap(), &ConnectOpts::default()).unwrap();
        let bytes: Vec<u8> = (0..size * 5 + 7).map(|i| (i / size) as u8).collect();
        assert_eq!(datagrams::send(s.as_fd(), None, &bytes, size).unwrap(), 6);
        let mut buf = vec![0; 2000];
        for i in 0..6 {
            let len = server.recv(&mut buf).unwrap();
            assert_eq!((len, buf[0]), (if i < 5 { size } else { 7 }, i as u8));
        }
    }
}

#[test]
fn nobody_there_is_an_error_of_the_socket_that_asks() {
    // (The system gives this port to nobody.)
    let gone = SocketAddr::from(([127, 0, 0, 1], 1));
    let s = datagrams_to(&gone, &ConnectOpts::default()).unwrap();
    datagrams::send(s.as_fd(), None, b"hello", 5).unwrap();
    let (mut room, since) = (Room::default(), Instant::now());
    let e = loop {
        match room.recv(s.as_fd()) {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => assert!(since.elapsed() < Duration::from_secs(5)),
            other => break other.unwrap_err(),
        }
    };
    assert_eq!(e.kind(), std::io::ErrorKind::ConnectionRefused);
}

/// A server that has answered `one` and is gone, as `s` hears of it: what it has received, and the error.
fn last_words() -> (Vec<Vec<u8>>, Option<std::io::ErrorKind>) {
    let server = client("127.0.0.1:0");
    let s = datagrams_to(&server.local_addr().unwrap(), &ConnectOpts::default()).unwrap();
    datagrams::send(s.as_fd(), None, b"hello", 5).unwrap();
    let (_, us) = server.recv_from(&mut [0; 8]).unwrap();
    server.send_to(b"one", us).unwrap();
    drop(server);
    datagrams::send(s.as_fd(), None, b"hello", 5).unwrap();
    // (It takes a moment until the system says that nobody is there, and looking would take the answer.)
    std::thread::sleep(Duration::from_millis(100));
    let (mut room, mut heard, mut failed) = (Room::default(), Vec::new(), None);
    for _ in 0..3 {
        match room.recv(s.as_fd()) {
            Ok((pieces, _)) => heard.extend((0..pieces).map(|i| room.get(i).bytes.to_vec())),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => assert!(failed.replace(e.kind()).is_none(), "it is told once"),
        }
        if let Some(e) = room.failed() {
            assert!(failed.replace(e.kind()).is_none(), "it is told once");
        }
    }
    (heard, failed)
}

/// Both are told, whatever comes with one call and in which order: Linux says the error first, and what had come before it with the
/// next call.
#[test]
fn an_error_that_comes_after_datagrams_is_not_lost() {
    // (A process that another test is just starting has a copy of the server's socket for a moment: then there is no
    // error.)
    let told = (0..10).map(|_| last_words()).find(|(_, e)| e.is_some());
    assert_eq!(told, Some((vec![b"one".to_vec()], Some(std::io::ErrorKind::ConnectionRefused))));
}

/// Nobody has said to which address the client has spoken: that is so with a broadcast.
#[test]
fn an_answer_goes_out_without_an_address_to_come_from() {
    for (at, from, only) in [("0.0.0.0:0", "127.0.0.1:0", true), ("127.0.0.1:0", "127.0.0.1:0", true), ("[::]:0", "[::1]:0", true), ("[::]:0", "127.0.0.1:0", false)] {
        let (s, _) = listener(at, only);
        let c = client(from);
        let way = Way { to: c.local_addr().unwrap(), from: None };
        for (bytes, each) in [(&b"answer"[..], 6), (b"answers", 4)] {
            let count = bytes.len().div_ceil(each);
            assert_eq!(datagrams::send(s.as_fd(), Some(way), bytes, each).map_err(|e| format!("{at} {from}: {e}")), Ok(count));
            let got: Vec<u8> = (0..count).flat_map(|_| { let mut buf = [0; 16]; let n = c.recv(&mut buf).unwrap(); buf[..n].to_vec() }).collect();
            assert_eq!(got, bytes);
        }
    }
}

/// On FreeBSD the system does not tell it for such a socket, and takes no such answer.
#[test]
fn a_listener_at_one_address_answers_from_there() {
    for (at, only) in [("127.0.0.1:0", true), ("[::1]:0", true), ("[::ffff:127.0.0.1]:0", false)] {
        let (s, addr) = listener(at, only);
        let c = client(&SocketAddr::new(addr.ip(), 0).to_string());
        c.send_to(b"who", addr).unwrap();
        let got = receive(&s, &mut Room::default(), 1);
        assert_eq!(got[0].2.map(|ip| ip.to_canonical()).unwrap_or(addr.ip()), addr.ip(), "{at}");
        let way = Way { to: got[0].1.unwrap(), from: got[0].2 };
        assert_eq!(datagrams::send(s.as_fd(), Some(way), b"me", 2).map_err(|e| format!("{at} {way:?}: {e}")), Ok(1));
        assert_eq!(c.recv_from(&mut [0; 8]).unwrap(), (2, addr));
    }
}

/// The length of each is the caller's to know; without one it is all one datagram.
#[test]
fn datagrams_without_a_length_are_one() {
    let server = client("127.0.0.1:0");
    let s = datagrams_to(&server.local_addr().unwrap(), &ConnectOpts::default()).unwrap();
    assert_eq!(datagrams::send(s.as_fd(), None, b"hello", 0).unwrap(), 1);
    assert_eq!(server.recv(&mut [0; 8]).unwrap(), 5);
}

#[test]
fn a_datagram_that_no_way_takes_is_refused_and_the_next_one_goes() {
    let server = client("127.0.0.1:0");
    let s = datagrams_to(&server.local_addr().unwrap(), &ConnectOpts::default()).unwrap();
    let too_long = vec![0; 66_000];
    assert!(datagrams::send(s.as_fd(), None, &too_long, too_long.len()).is_err());
    assert_eq!(datagrams::send(s.as_fd(), None, b"", 0).unwrap(), 1);
    assert_eq!(server.recv(&mut [0; 4]).unwrap(), 0);
}
