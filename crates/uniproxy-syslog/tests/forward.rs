//! Forwarding a ring to a syslog server over TCP: framing, reconnect after a refused connection,
//! and a server that stops reading.

use std::io::{self, Read};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_syslog::{ForwardSpec, LINE_COST, Proto, Ring, RingSet, forward};

fn spec(addr: SocketAddr, proto: Proto, write_timeout: Duration) -> ForwardSpec {
    ForwardSpec {
        server: addr.into(),
        addrs: Vec::new(),
        proto,
        connect_timeout: Duration::from_secs(1),
        write_timeout,
        max_reuse: None,
    }
}

fn ring(name: &str, capacity: usize) -> Arc<Ring> {
    RingSet::new().create(name, capacity).unwrap()
}

/// The next connection, or a panic when none comes in time: a test must not wait forever.
fn accept_within(listener: &TcpListener, within: Duration) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + within;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                return stream;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => panic!("accept: {e}"),
        }
        assert!(Instant::now() < deadline, "no connection in {within:?}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// One octet-counted frame: `<length> <message>`.
fn read_frame(stream: &mut TcpStream) -> Vec<u8> {
    let mut len = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte).unwrap();
        if byte[0] == b' ' {
            break;
        }
        len.push(byte[0]);
    }
    let n: usize = std::str::from_utf8(&len).unwrap().parse().unwrap();
    let mut msg = vec![0u8; n];
    stream.read_exact(&mut msg).unwrap();
    msg
}

#[test]
fn lines_reach_the_server_in_octet_count_framing() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let ring = ring("events", 4096);
    forward(Arc::clone(&ring), spec(addr, Proto::OctetCount, Duration::from_secs(5))).unwrap();
    let mut stream = accept_within(&listener, Duration::from_secs(10));
    assert!(ring.push(b"one"));
    assert!(ring.push(b"two two"));
    assert_eq!(read_frame(&mut stream), b"one");
    assert_eq!(read_frame(&mut stream), b"two two");
}

#[test]
fn lines_reach_the_server_with_legacy_framing_as_lf_lines() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let ring = ring("events", 4096);
    forward(Arc::clone(&ring), spec(addr, Proto::Legacy, Duration::from_secs(5))).unwrap();
    let mut stream = accept_within(&listener, Duration::from_secs(10));
    assert!(ring.push(b"alpha"));
    let mut got = [0u8; 6];
    stream.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"alpha\n");
}

#[test]
fn a_server_that_is_down_is_tried_again_after_a_pause() {
    // A port that nothing listens on: the first attempts are refused.
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let ring = ring("events", 4096);
    forward(Arc::clone(&ring), spec(port, Proto::Legacy, Duration::from_secs(5))).unwrap();
    // What is written meanwhile waits in the ring.
    assert!(ring.push(b"early"));
    std::thread::sleep(Duration::from_millis(100));
    let listener = TcpListener::bind(port).unwrap();
    let mut stream = accept_within(&listener, Duration::from_secs(10));
    assert!(ring.push(b"later"));
    let mut got = [0u8; 12];
    stream.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"early\nlater\n");
}

#[test]
fn lines_written_while_the_server_was_away_are_sent_to_it_later() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let ring = ring("events", 4096);
    forward(Arc::clone(&ring), spec(listener.local_addr().unwrap(), Proto::Legacy, Duration::from_secs(5))).unwrap();
    let mut first = accept_within(&listener, Duration::from_secs(10));
    ring.push(b"one");
    let mut got = [0u8; 4];
    first.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"one\n");
    // The server closes. The forwarder finds out before it writes, not from a write that is lost.
    drop(first);
    std::thread::sleep(Duration::from_millis(200));
    ring.push(b"two");
    let mut second = accept_within(&listener, Duration::from_secs(10));
    second.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"two\n");
}

#[test]
fn a_server_that_stops_reading_is_dropped_and_reconnected() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let ring = ring("events", 64 << 20);
    forward(Arc::clone(&ring), spec(addr, Proto::Legacy, Duration::from_millis(100))).unwrap();
    // The first connection is accepted and never read.
    let _stalled = accept_within(&listener, Duration::from_secs(10));
    let line = vec![b'x'; 1000];
    let mut pushed = 0;
    while pushed < (16 << 20) {
        ring.push(&line);
        pushed += line.len();
    }
    // A new connection after the write timeout: the forwarder gave up on the first one.
    let _second = accept_within(&listener, Duration::from_secs(10));
}

#[test]
fn a_line_longer_than_the_ring_is_refused_and_counted() {
    let ring = ring("small", LINE_COST + 10);
    assert!(ring.push(&[b'z'; 10]));
    assert!(!ring.push(&[b'z'; 11]));
    assert_eq!(ring.stats().dropped, 1);
}

/// Nothing is lost between a connection that has carried enough and the next one, which does not wait for
/// the pause of a failure.
#[test]
fn a_connection_gives_way_to_the_next_after_so_many_lines() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let ring = ring("events", 4096);
    let spec = ForwardSpec { max_reuse: Some(1), ..spec(addr, Proto::Legacy, Duration::from_secs(5)) };
    forward(Arc::clone(&ring), spec).unwrap();
    let began = Instant::now();
    for pair in [["a", "b"], ["c", "d"], ["e", "f"]] {
        let mut stream = accept_within(&listener, Duration::from_secs(10));
        // One after the other, so that they are two sendings.
        let mut got = [0; 2];
        for line in pair {
            assert!(ring.push(line.as_bytes()));
            stream.read_exact(&mut got).unwrap();
            assert_eq!(got, [line.as_bytes()[0], b'\n']);
        }
        assert_eq!(stream.read(&mut got).unwrap(), 0, "it has carried two");
    }
    assert!(began.elapsed() < Duration::from_millis(1900), "{:?}", began.elapsed());
}
