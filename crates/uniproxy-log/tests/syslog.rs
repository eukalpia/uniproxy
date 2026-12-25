//! Access lines sent to syslog targets by the writer thread.

use std::net::{TcpListener, UdpSocket};
use std::time::{Duration, Instant};

use uniproxy_log::{Level, LogOptions, Logger, Sink, syslog_targets};

#[test]
fn bad_directive_is_an_error() {
    assert!(syslog_targets("uniproxy", ["udp@127.0.0.1:514 nosuch"]).is_err());
    assert!(
        syslog_targets("uniproxy", ["ring@events local0"]).is_err(),
        "ring targets need RingSet"
    );
    assert!(syslog_targets("uniproxy", ["udp@127.0.0.1:514 local0 info"]).is_ok());
}

#[test]
fn udp_target_on_localhost_gets_an_rfc3164_line() {
    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let port = rx.local_addr().unwrap().port();
    let directive = format!("udp@127.0.0.1:{port} local0 info");
    let targets = syslog_targets("uniproxy", [directive.as_str()]).unwrap();

    let logger = Logger::try_start_with_syslog(Sink::Discard, LogOptions::default(), targets).unwrap();
    let h = logger.handle();
    h.log(|lb| lb.push_str("\"GET /hello\" 200"));
    drop(logger); // Drains the rings and sends before it returns.

    let mut buf = [0u8; 2048];
    let (n, _) = rx.recv_from(&mut buf).expect("a datagram");
    let line = std::str::from_utf8(&buf[..n]).unwrap();
    // local0.info = 16 * 8 + 6
    assert!(line.starts_with("<134>"), "{line}");
    assert!(line.contains(" uniproxy["), "tag and pid: {line}");
    // Datagrams end with one LF, the framing the transport adds (see uniproxy-syslog).
    assert!(line.ends_with("\"GET /hello\" 200\n"), "message: {line:?}");
}

#[test]
fn sink_and_syslog_both_receive_each_line() {
    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let port = rx.local_addr().unwrap().port();
    let directive = format!("udp@127.0.0.1:{port} local1 info");
    let targets = syslog_targets("edge", [directive.as_str()]).unwrap();
    let path = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("syslog-both-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&path);

    let logger =
        Logger::try_start_with_syslog(Sink::File(path.clone()), LogOptions::default(), targets).unwrap();
    let h = logger.handle();
    h.log(|lb| lb.push_str("one"));
    h.log(|lb| lb.push_str("two"));
    drop(logger);

    assert_eq!(std::fs::read_to_string(&path).unwrap(), "one\ntwo\n");
    let _ = std::fs::remove_file(&path);
    let mut buf = [0u8; 2048];
    let (n, _) = rx.recv_from(&mut buf).unwrap();
    assert!(std::str::from_utf8(&buf[..n]).unwrap().ends_with(" one\n"));
    let (n, _) = rx.recv_from(&mut buf).unwrap();
    assert!(std::str::from_utf8(&buf[..n]).unwrap().ends_with(" two\n"));
}

#[cfg(unix)]
#[test]
fn unix_datagram_target_gets_the_line() {
    use std::os::unix::net::UnixDatagram;

    let path = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("syslog-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let rx = UnixDatagram::bind(&path).unwrap();
    rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let directive = format!("unix:{} local1", path.display());
    let targets = syslog_targets("uniproxy", [directive.as_str()]).unwrap();

    let logger = Logger::try_start_with_syslog(Sink::Discard, LogOptions::default(), targets).unwrap();
    logger.handle().log(|lb| lb.push_str("over the socket"));
    drop(logger);

    let mut buf = [0u8; 2048];
    let n = rx.recv(&mut buf).expect("a datagram");
    let line = std::str::from_utf8(&buf[..n]).unwrap();
    // local1.info = 17 * 8 + 6
    assert!(line.starts_with("<142>"), "{line}");
    assert!(line.ends_with(" over the socket\n"), "{line:?}");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn down_targets_count_drops_and_errors_without_slowing_the_writer() {
    // A TCP target whose port refuses connections: its worker backs off and the queue fills.
    let closed = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    // A unix target with no socket behind it: every send fails.
    let missing = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("no-such-{}.sock", std::process::id()));
    let tcp = format!("tcp@127.0.0.1:{closed} local0");
    let unix = format!("unix:{} local0", missing.display());
    let targets = syslog_targets("uniproxy", [tcp.as_str(), unix.as_str()]).unwrap();

    let logger = Logger::try_start_with_syslog(Sink::Discard, LogOptions::default(), targets).unwrap();
    let h = logger.handle();
    let start = Instant::now();
    let total = 200_000u64;
    for i in 0..total {
        h.log(|lb| {
            lb.push_str("GET /burst ");
            lb.push_u64(i);
        });
    }
    let produced = start.elapsed();
    assert!(
        produced < Duration::from_secs(5),
        "producer slowed down: {produced:?}"
    );

    // The writer is asynchronous: wait for its counters to show the work.
    let deadline = Instant::now() + Duration::from_secs(10);
    let stats = loop {
        let s = logger.syslog_stats();
        // The error of the first attempt comes before the queue is full.
        let done = s[0].dropped > 0 && s[1].errors > 0;
        if done || Instant::now() > deadline {
            break s;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(stats.len(), 2, "{stats:?}");
    let tcp_stats = &stats[0];
    assert_eq!(tcp_stats.name, tcp.split(' ').next().unwrap());
    assert!(
        tcp_stats.dropped > 0,
        "a full queue must count drops: {tcp_stats:?}"
    );
    assert_eq!(
        tcp_stats.sent, 0,
        "nothing is ever delivered to a closed port: {tcp_stats:?}"
    );
    let unix_stats = &stats[1];
    assert_eq!(unix_stats.sent, 0, "{unix_stats:?}");
    assert!(
        unix_stats.errors > 0,
        "a missing socket is an error: {unix_stats:?}"
    );

    let t = Instant::now();
    drop(logger);
    assert!(
        t.elapsed() < Duration::from_secs(5),
        "shutdown waited on a dead target"
    );
}

#[test]
fn no_syslog_targets_means_no_stats() {
    let logger = Logger::try_start(Sink::Discard, LogOptions::default()).unwrap();
    assert!(logger.syslog_stats().is_empty());
}

/// A target that wants only errors gets only those; the file gets every line, without a trace of
/// the level.
#[test]
fn a_line_is_sent_at_its_level() {
    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let directive = format!("udp@{} local0 err", rx.local_addr().unwrap());
    let targets = syslog_targets("uniproxy", [directive.as_str()]).unwrap();
    let path = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("syslog-levels-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let logger = Logger::try_start_with_syslog(Sink::File(path.clone()), LogOptions::default(), targets).unwrap();
    let h = logger.handle();
    h.log(|lb| lb.push_str("fine"));
    h.log_at(Level::Err, |lb| lb.push_str("bad"));
    h.log_at(Level::Emerg, |lb| lb.push_str("worst"));
    h.log_at(Level::Debug, |_| {});
    drop(logger);

    assert_eq!(std::fs::read_to_string(&path).unwrap(), "fine\nbad\nworst\n\n");
    let _ = std::fs::remove_file(&path);
    let got = || {
        let mut buf = [0u8; 2048];
        let (n, _) = rx.recv_from(&mut buf).unwrap();
        String::from_utf8(buf[..n].to_vec()).unwrap()
    };
    // local0 = 16 * 8, and the number of the level.
    let (first, second) = (got(), got());
    assert!(first.starts_with("<131>") && first.ends_with(" bad\n"), "{first:?}");
    assert!(second.starts_with("<128>") && second.ends_with(" worst\n"), "{second:?}");
}

#[test]
fn the_hostname_of_the_header_is_the_one_given() {
    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let port = rx.local_addr().unwrap().port();
    let directive = format!("udp@127.0.0.1:{port} local1 info");
    let targets = uniproxy_log::syslog_targets_as("edge", Some("edge-7".to_string()), [directive.as_str()]).unwrap();
    let logger = Logger::try_start_with_syslog(Sink::Discard, LogOptions::default(), targets).unwrap();
    logger.handle().log(|lb| lb.push_str("one"));
    drop(logger);
    let mut buf = [0u8; 2048];
    let (n, _) = rx.recv_from(&mut buf).unwrap();
    let text = std::str::from_utf8(&buf[..n]).unwrap();
    assert!(text.contains(" edge-7 edge["), "{text}");
}

#[test]
fn structured_data_goes_into_the_rfc5424_header_of_its_line() {
    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let port = rx.local_addr().unwrap().port();
    let directive = format!("udp@127.0.0.1:{port} format rfc5424 local0");
    let targets = uniproxy_log::syslog_targets_as("edge", Some("edge-7".to_string()), [directive.as_str()]).unwrap();
    let logger = Logger::try_start_with_syslog(Sink::Discard, LogOptions::default(), targets).unwrap();
    let h = logger.handle();
    assert!(h.wants_sd());
    h.log_sd_at(Level::Info, |lb| lb.push_str("[ex@1 k=\"v\"]"), |lb| lb.push_str("msg"));
    drop(logger);
    let mut buf = [0u8; 2048];
    let (n, _) = rx.recv_from(&mut buf).unwrap();
    let text = std::str::from_utf8(&buf[..n]).unwrap();
    // local0.info = 134; RFC 5424: PRI VERSION TIME HOST APP PROCID MSGID SD MSG
    assert!(text.starts_with("<134>1 "), "{text}");
    assert!(text.contains(" edge-7 edge "), "hostname, tag, then pid: {text}");
    assert!(text.ends_with(" - [ex@1 k=\"v\"] msg\n"), "{text:?}");
}

#[test]
fn a_line_without_structured_data_has_nil_there_and_the_file_gets_only_the_message() {
    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let port = rx.local_addr().unwrap().port();
    let directive = format!("udp@127.0.0.1:{port} format rfc5424 local0");
    let targets = syslog_targets("edge", [directive.as_str()]).unwrap();
    let path = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("syslog-sd-file-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let logger = Logger::try_start_with_syslog(Sink::File(path.clone()), LogOptions::default(), targets).unwrap();
    let h = logger.handle();
    h.log_sd_at(Level::Info, |lb| lb.push_str("[ex@1 k=\"v\"]"), |lb| lb.push_str("with"));
    h.log_sd_at(Level::Info, |lb| lb.push_str(""), |lb| lb.push_str("without"));
    drop(logger);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "with\nwithout\n");
    let _ = std::fs::remove_file(&path);
    let mut buf = [0u8; 2048];
    let (n, _) = rx.recv_from(&mut buf).unwrap();
    assert!(std::str::from_utf8(&buf[..n]).unwrap().ends_with(" - [ex@1 k=\"v\"] with\n"));
    let (n, _) = rx.recv_from(&mut buf).unwrap();
    let text = std::str::from_utf8(&buf[..n]).unwrap();
    assert!(text.ends_with(" - - without\n"), "{text:?}");
}

#[test]
fn without_syslog_targets_the_structured_data_is_not_rendered() {
    let logger = Logger::try_start(Sink::Discard, LogOptions::default()).unwrap();
    let h = logger.handle();
    assert!(!h.wants_sd());
    let mut rendered = false;
    h.log_sd_at(Level::Info, |_| rendered = true, |lb| lb.push_str("x"));
    assert!(!rendered);
}

#[test]
fn one_writer_sends_each_handles_own_tag() {
    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let port = rx.local_addr().unwrap().port();
    let directive = format!("udp@127.0.0.1:{port} local1 info");
    let targets = syslog_targets("edge", [directive.as_str()]).unwrap();
    let logger = Logger::try_start_with_syslog(Sink::Discard, LogOptions::default(), targets).unwrap();
    logger.handle_tagged("api").log(|lb| lb.push_str("one"));
    logger.handle_tagged("web").log(|lb| lb.push_str("two"));
    logger.handle().log(|lb| lb.push_str("three"));
    drop(logger);
    let mut buf = [0u8; 2048];
    let mut lines = Vec::new();
    for _ in 0..3 {
        let (n, _) = rx.recv_from(&mut buf).unwrap();
        lines.push(std::str::from_utf8(&buf[..n]).unwrap().to_string());
    }
    assert!(lines[0].contains(" api["), "{:?}", lines[0]);
    assert!(lines[1].contains(" web["), "{:?}", lines[1]);
    assert!(lines[2].contains(" edge["), "{:?}", lines[2]);
    assert!(lines.iter().all(|l| !l.bytes().any(|b| b == 0x1e || b == 0x1f)));
}
