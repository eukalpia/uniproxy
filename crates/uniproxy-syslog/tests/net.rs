//! Delivery over real sockets: UDP, unix datagram, TCP octet-counting with reconnect,
//! drop and error counters, and per-target level and sample filtering.

use std::io::Read;
use std::net::{TcpListener, UdpSocket};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use uniproxy_syslog::{Ident, Level, LogRecord, LogTargets, RingSet, Timestamp};

fn ident() -> Ident {
    Ident {
        tag: "haproxy".to_string(),
        hostname: Some("host1".to_string()),
        pid: 4242,
        tz_offset_secs: 0,
    }
}

fn rec(level: Level, msg: &'static [u8]) -> LogRecord<'static> {
    LogRecord {
        level,
        timestamp: Timestamp::new(1_704_164_645, 123_456),
        tag: None,
        message: msg,
        sd: b"",
    }
}

fn targets_with(lines: &[&str]) -> LogTargets {
    let rings = RingSet::new();
    let mut t = LogTargets::new(ident());
    for line in lines {
        t.add_line(line, &rings)
            .unwrap_or_else(|e| panic!("{line:?}: {e}"));
    }
    t
}

#[test]
fn udp_delivers_the_exact_line_with_trailing_lf() {
    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let port = rx.local_addr().unwrap().port();
    let targets = targets_with(&[&format!("udp@127.0.0.1:{port} format rfc5424 local0 info")]);

    assert_eq!(targets.send(&rec(Level::Info, b"hello")), 1);

    let mut buf = [0u8; 2048];
    let (n, _) = rx.recv_from(&mut buf).unwrap();
    assert_eq!(
        &buf[..n],
        b"<134>1 2024-01-02T03:04:05.123456+00:00 host1 haproxy 4242 - - hello\n"
    );
}

#[test]
fn bare_ip_port_is_udp() {
    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let port = rx.local_addr().unwrap().port();
    let targets = targets_with(&[&format!("127.0.0.1:{port} format raw local0 info")]);

    assert_eq!(targets.send(&rec(Level::Info, b"bare")), 1);
    let mut buf = [0u8; 64];
    let (n, _) = rx.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"bare\n");
}

#[test]
fn each_target_filters_by_its_own_level() {
    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = rx.local_addr().unwrap().port();
    let rings = RingSet::new();
    let ring = rings.create("ev", 4096).unwrap();
    let mut targets = LogTargets::new(ident());
    targets
        .add_line(
            &format!("udp@127.0.0.1:{port} format raw local0 err"),
            &rings,
        )
        .unwrap();
    targets
        .add_line("ring@ev format raw local0 debug", &rings)
        .unwrap();

    // info is more verbose than err: only the ring takes it.
    assert_eq!(targets.send(&rec(Level::Info, b"info-line")), 1);
    // err is accepted by both.
    assert_eq!(targets.send(&rec(Level::Err, b"err-line")), 2);

    rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buf = [0u8; 64];
    let (n, _) = rx.recv_from(&mut buf).unwrap();
    assert_eq!(
        &buf[..n],
        b"err-line\n",
        "the udp target must not receive info"
    );

    let mut reader = ring.reader();
    let mut seen = Vec::new();
    while let Some(item) = reader.next_item() {
        if let uniproxy_syslog::ReadItem::Message(m) = item {
            seen.push(m.to_vec());
        }
    }
    assert_eq!(seen, vec![b"info-line".to_vec(), b"err-line".to_vec()]);
}

#[test]
fn sampling_applies_per_target_and_is_counted_by_send() {
    // sample is written as "sample <ranges>:<size>" before the facility.
    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = rx.local_addr().unwrap().port();
    let targets = targets_with(&[&format!(
        "udp@127.0.0.1:{port} format raw sample 1,3-4:5 local0 info"
    )]);
    let delivered: Vec<usize> = (0..10)
        .map(|_| targets.send(&rec(Level::Info, b"m")))
        .collect();
    assert_eq!(delivered, vec![1, 0, 1, 1, 0, 1, 0, 1, 1, 0]);
    assert_eq!(targets.stats()[0].sent, 6);
}

#[cfg(unix)]
#[test]
fn unix_datagram_delivers_to_path() {
    use std::os::unix::net::UnixDatagram;

    let path = std::env::temp_dir().join(format!("uxsyslog-{}-a.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let rx = UnixDatagram::bind(&path).unwrap();
    rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

    let targets = targets_with(&[&format!("unix:{} format raw local0 info", path.display())]);
    assert_eq!(targets.send(&rec(Level::Info, b"unix-hello")), 1);

    let mut buf = [0u8; 128];
    let n = rx.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"unix-hello\n");
    drop(rx);
    let _ = std::fs::remove_file(&path);
}

#[cfg(unix)]
#[test]
fn unix_missing_peer_counts_an_error_not_a_drop() {
    let path = std::env::temp_dir().join(format!("uxsyslog-{}-missing.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let targets = targets_with(&[&format!("unix:{} format raw local0 info", path.display())]);
    assert_eq!(targets.send(&rec(Level::Info, b"lost")), 0);
    let stats = &targets.stats()[0];
    assert_eq!(stats.errors, 1);
    assert_eq!(stats.dropped, 0);
    assert_eq!(stats.sent, 0);
}

#[test]
fn tcp_frames_use_octet_counting_without_lf() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let targets = targets_with(&[&format!("tcp@127.0.0.1:{port} format raw local0 info")]);

    assert_eq!(targets.send(&rec(Level::Info, b"first")), 1);
    assert_eq!(targets.send(&rec(Level::Info, b"second-msg")), 1);

    let (mut conn, _) = listener.accept().unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let expected: &[u8] = b"5 first10 second-msg";
    let mut got = vec![0u8; expected.len()];
    conn.read_exact(&mut got).unwrap();
    assert_eq!(got, expected);
}

#[test]
fn tcp_reconnects_after_the_listener_restarts() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let targets = targets_with(&[&format!("tcp@{addr} format raw local0 info")]);

    assert_eq!(targets.send(&rec(Level::Info, b"before")), 1);
    let (mut conn, _) = listener.accept().unwrap();
    let mut got = [0u8; 8];
    conn.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"6 before");

    // The peer goes away completely, then comes back on the same port.
    drop(conn);
    drop(listener);
    let listener = TcpListener::bind(addr).unwrap();

    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let Ok((mut conn, _)) = listener.accept() else {
            return;
        };
        let mut buf = [0u8; 256];
        loop {
            match conn.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    if tx.send(buf[..n].to_vec()).is_err() {
                        return;
                    }
                }
            }
        }
    });

    // Keep offering lines; the worker reconnects with its backoff and delivers them.
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut collected = Vec::new();
    loop {
        targets.send(&rec(Level::Info, b"after"));
        while let Ok(chunk) = rx.recv_timeout(Duration::from_millis(200)) {
            collected.extend_from_slice(&chunk);
        }
        if collected.windows(7).any(|w| w == b"5 after") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "no frame after restart; got {collected:?}"
        );
    }
}

#[test]
fn tcp_queue_overflow_with_peer_gone_is_dropped_and_counted() {
    // Reserve a port, then close it so nothing listens there.
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let rings = RingSet::new();
    let mut targets = LogTargets::new(ident()).with_queue_limit(4096);
    targets
        .add_line(
            &format!("tcp@127.0.0.1:{port} format raw local0 info"),
            &rings,
        )
        .unwrap();

    let msg = vec![b'x'; 100];
    let mut accepted = 0;
    for _ in 0..200 {
        let rec = LogRecord {
            level: Level::Info,
            timestamp: Timestamp::new(0, 0),
            tag: None,
            message: &msg,
            sd: b"",
        };
        accepted += targets.send(&rec);
    }
    let stats = &targets.stats()[0];
    assert!(stats.dropped >= 150, "dropped {}", stats.dropped);
    assert!(accepted <= 45, "accepted {accepted}");
    assert_eq!(stats.sent, 0);

    // The worker's connect attempts fail and are counted as errors.
    let deadline = Instant::now() + Duration::from_secs(5);
    while targets.stats()[0].errors == 0 {
        assert!(Instant::now() < deadline, "no connect error recorded");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn stderr_target_is_written_by_a_worker_and_counted() {
    let targets = targets_with(&["stderr format raw local0 info"]);
    assert_eq!(
        targets.send(&rec(Level::Info, b"uniproxy-syslog test line (stderr)")),
        1
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while targets.stats()[0].sent == 0 {
        assert!(Instant::now() < deadline, "stderr line was not written");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(targets.stats()[0].sent, 1);
}

#[test]
fn empty_message_is_not_sent() {
    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = rx.local_addr().unwrap().port();
    let targets = targets_with(&[&format!("udp@127.0.0.1:{port} format raw local0 info")]);
    assert_eq!(targets.send(&rec(Level::Info, b"")), 0);
    assert_eq!(targets.stats()[0].sent, 0);
    assert_eq!(targets.stats()[0].dropped, 0);
}

#[test]
fn stats_are_named_after_the_target_as_written() {
    let targets = targets_with(&["127.0.0.1:514 format raw local0 info"]);
    assert_eq!(targets.stats()[0].name, "127.0.0.1:514");
    assert_eq!(targets.len(), 1);
}

/// Lines were lost whenever the worker was taking one out of the queue at the same moment.
#[test]
fn a_busy_worker_loses_no_line() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let targets = targets_with(&[&format!("tcp@{} format raw local0 info", listener.local_addr().unwrap())]);
    let reader = std::thread::spawn(move || std::io::copy(&mut listener.accept().unwrap().0, &mut std::io::sink()));
    for _ in 0..20_000 {
        assert_eq!(targets.send(&rec(Level::Info, b"a line")), 1, "{:?}", targets.stats());
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while targets.stats()[0].sent < 20_000 {
        assert!(Instant::now() < deadline, "{:?}", targets.stats());
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(targets.stats()[0].dropped, 0);
    drop(targets);
    reader.join().unwrap().unwrap();
}

/// Its lines wait until the name is found, and are sent then as they are to any other server.
#[test]
fn a_server_whose_name_nobody_has_looked_up_gets_its_lines() {
    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    rx.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let port = rx.local_addr().unwrap().port();
    let named = targets_with(&[&format!("udp4@localhost:{port} len 65535 format raw local0 info")]);
    // Longer than a datagram may be: it is lost, and the next one is not.
    let long = vec![b'x'; 65_534];
    let _ = named.send(&LogRecord { message: &long, ..rec(Level::Info, b"") });
    for line in [&b"one"[..], b"two"] {
        assert_eq!(named.send(&rec(Level::Info, line)), 1);
        let mut got = [0; 100];
        let n = loop {
            let n = rx.recv(&mut got).unwrap();
            if n < 100 {
                break n;
            }
        };
        assert_eq!(&got[..n], [line, b"\n"].concat());
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while named.stats()[0].sent < 2 {
        assert!(Instant::now() < deadline, "{:?}", named.stats());
        std::thread::sleep(Duration::from_millis(5));
    }
    let stats = &named.stats()[0];
    assert!(stats.sent == 2 && stats.errors > 0, "the lost one is an error and nothing else: {stats:?}");
}
