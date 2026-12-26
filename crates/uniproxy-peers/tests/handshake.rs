//! Handshake: `HAProxyS <maj>.<min>`, remote name, `<local> <pid> <rel>`, then a status line.
//! Behaviour is taken from `peer_getline_version`, `peer_getline_host`, `peer_getline_last`,
//! `peer_io_handler` and the status codes in `peers.c`.

use uniproxy_peers::session::{CloseReason, Event, Role, Session};

fn drain(s: &mut Session) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(f) = s.poll_output() {
        out.extend_from_slice(&f);
    }
    out
}

fn accept(known: &[&str]) -> Session {
    Session::new(Role::Accept, "b", "a")
        .unwrap()
        .with_known_peers(known)
}

#[test]
fn connect_sends_the_three_line_hello() {
    // peer_prepare_hellomsg: "HAProxyS %d.%d\n%s\n%s %d %d\n" with major 2, minor 1,
    // remote name, local name, pid, relative pid (HAProxy hard-codes 1).
    let mut c = Session::new(Role::Connect, "a", "b")
        .unwrap()
        .with_process(1234, 1);
    assert_eq!(drain(&mut c), b"HAProxyS 2.1\nb\na 1234 1\n");
}

#[test]
fn downgrade_says_minor_zero() {
    let mut c = Session::new(Role::Connect, "a", "b")
        .unwrap()
        .with_downgrade();
    assert_eq!(drain(&mut c), b"HAProxyS 2.0\nb\na 0 1\n");
}

#[test]
fn successful_handshake_both_sides() {
    let mut c = Session::new(Role::Connect, "a", "b").unwrap();
    let mut b = accept(&["a"]);
    let hello = drain(&mut c);
    let ev = b.feed(&hello);
    assert!(ev.contains(&Event::Established));
    assert_eq!(b.remote_name(), "a");
    // Status 200 is "200\n".
    let status = drain(&mut b);
    assert_eq!(status, b"200\n");
    let ev = c.feed(&status);
    assert_eq!(ev, vec![Event::Established]);
    assert!(c.is_established() && b.is_established());
}

#[test]
fn crlf_line_endings_are_accepted() {
    let mut b = accept(&["a"]);
    b.feed(b"HAProxyS 2.1\r\nb\r\na 0 1\r\n");
    assert_eq!(drain(&mut b), b"200\n");
    assert!(b.is_established());
}

#[test]
fn minor_zero_from_the_peer_is_accepted() {
    let mut b = accept(&["a"]);
    b.feed(b"HAProxyS 2.0\nb\na 0 1\n");
    assert_eq!(drain(&mut b), b"200\n");
}

fn refused_with(input: &[u8], known: &[&str], busy: bool) -> (Vec<u8>, Option<CloseReason>) {
    let mut b = accept(known).with_busy(busy);
    b.feed(input);
    let out = drain(&mut b);
    (out, b.close_reason().cloned())
}

#[test]
fn every_error_status_is_sent_and_closes_the_session() {
    let cases: &[(&[u8], u16)] = &[
        // 501: first line does not start with "HAProxyS ".
        (b"GET / HTTP/1.1\nb\na 0 1\n", 501),
        (b"HAProxyS2.1\nb\na 0 1\n", 501),
        // 501: third line without the space that separates the peer name from the pid.
        (b"HAProxyS 2.1\nb\nabc\n", 501),
        // 502: unparsable or unsupported version (major must be 2, minor <= 1).
        (b"HAProxyS 3.0\nb\na 0 1\n", 502),
        (b"HAProxyS 2.2\nb\na 0 1\n", 502),
        (b"HAProxyS 2\nb\na 0 1\n", 502),
        (b"HAProxyS 2.x\nb\na 0 1\n", 502),
        (b"HAProxyS 2.1.0\nb\na 0 1\n", 502),
        (b"HAProxyS \nb\na 0 1\n", 502),
        // 503: second line is not our local name.
        (b"HAProxyS 2.1\nc\na 0 1\n", 503),
        // 504: third line names a peer we do not know.
        (b"HAProxyS 2.1\nb\nz 0 1\n", 504),
    ];
    for (input, code) in cases {
        let (out, reason) = refused_with(input, &["a"], false);
        assert_eq!(
            out,
            format!("{code}\n").into_bytes(),
            "input {:?}",
            String::from_utf8_lossy(input)
        );
        // 504 is a close reason of its own: the name is told apart from the others.
        let expected = if *code == 504 {
            CloseReason::UnknownPeer { claimed: "z".into() }
        } else {
            CloseReason::RefusedHandshake(*code)
        };
        assert_eq!(
            reason,
            Some(expected),
            "input {:?}",
            String::from_utf8_lossy(input)
        );
    }
}

#[test]
fn try_again_300_when_the_peer_is_busy() {
    let (out, reason) = refused_with(b"HAProxyS 2.1\nb\na 0 1\n", &["a"], true);
    assert_eq!(out, b"300\n");
    assert_eq!(reason, Some(CloseReason::RefusedHandshake(300)));
}

#[test]
fn overlong_handshake_line_is_a_protocol_error() {
    let mut line = b"HAProxyS 2.1\n".to_vec();
    line.extend(std::iter::repeat_n(b'x', 600));
    let (out, reason) = refused_with(&line, &["a"], false);
    assert_eq!(out, b"501\n");
    assert_eq!(reason, Some(CloseReason::RefusedHandshake(501)));
}

#[test]
fn unknown_peer_is_checked_against_the_known_list() {
    let (out, _) = refused_with(b"HAProxyS 2.1\nb\nq 0 1\n", &["a", "q"], false);
    assert_eq!(out, b"200\n");
}

#[test]
fn bytes_arriving_one_at_a_time_give_the_same_result() {
    let mut b = accept(&["a"]);
    let hello = b"HAProxyS 2.1\nb\na 0 1\n";
    for byte in hello {
        b.feed(std::slice::from_ref(byte));
    }
    assert_eq!(drain(&mut b), b"200\n");
    assert!(b.is_established());
}

#[test]
fn connect_side_reads_the_status_line() {
    for (status, expected) in [
        (&b"300\n"[..], CloseReason::RejectedHandshake(300)),
        (b"501\n", CloseReason::RejectedHandshake(501)),
        (b"502\n", CloseReason::RejectedHandshake(502)),
        (b"503\n", CloseReason::RejectedHandshake(503)),
        (b"504\n", CloseReason::RejectedHandshake(504)),
    ] {
        let mut c = Session::new(Role::Connect, "a", "b").unwrap();
        drain(&mut c);
        c.feed(status);
        assert_eq!(c.close_reason(), Some(&expected));
        assert!(!c.is_established());
    }
}

#[test]
fn connect_side_garbage_status_closes_silently() {
    let mut c = Session::new(Role::Connect, "a", "b").unwrap();
    drain(&mut c);
    let ev = c.feed(b"abc\n");
    assert!(matches!(
        ev.as_slice(),
        [Event::Closed(CloseReason::ProtocolError)]
    ));
    assert_eq!(
        drain(&mut c),
        b"",
        "HAProxy sends nothing back on a bad status"
    );
}

#[test]
fn connect_status_split_across_reads_and_frames_after_it() {
    let mut c = Session::new(Role::Connect, "a", "b").unwrap();
    drain(&mut c);
    assert!(c.feed(b"2").is_empty());
    // The status completes and a heartbeat (00 04) follows in the same read.
    let ev = c.feed(b"00\n\x00\x04");
    assert_eq!(ev[0], Event::Established);
    assert!(ev.contains(&Event::Heartbeat));
}

#[test]
fn handshake_times_out_after_five_seconds() {
    let mut b = accept(&["a"]);
    // The handshake clock starts at the first tick.
    assert!(b.on_tick(0).is_empty());
    assert!(b.on_tick(4_999).is_empty());
    assert_eq!(b.on_tick(5_000), vec![Event::Closed(CloseReason::Timeout)]);
}

#[test]
fn invalid_names_are_rejected_at_construction() {
    assert!(Session::new(Role::Connect, "", "b").is_err());
    assert!(Session::new(Role::Connect, "a b", "b").is_err());
    assert!(Session::new(Role::Connect, "a", "b\n").is_err());
}

/// Only the process that has our own name teaches without being asked. Another member that says "this was
/// everything" on its own is not believed.
#[test]
fn only_our_own_name_teaches_unasked() {
    for (name, partial, learns) in [("b", 1, true), ("b", 2, true), ("peer1", 1, false)] {
        let mut s = accept(&["peer1", "b"]);
        s.feed(b"HAProxyS 2.1\nb\n");
        assert!(!s.is_learning(), "nobody has said who it is");
        s.feed(format!("{name} 1 1\n").as_bytes());
        assert_eq!(s.is_learning(), learns, "{name}");
        let told = s.feed(&[0, partial]);
        assert_eq!(told.contains(&Event::ResyncFinished { partial: partial == 2 }), learns, "{name}");
    }
}

/// A peer whose session must stay is not let in, and gets no answer: that is what makes a HAProxy try again.
#[test]
fn a_peer_that_has_a_session_to_keep_is_closed_without_an_answer() {
    let mut s = accept(&["peer1", "peer2"]);
    s.set_kept_peers(vec!["peer1".to_owned()]);
    s.feed(b"HAProxyS 2.1\nb\npeer1 1 1\n");
    assert_eq!(s.close_reason(), Some(&CloseReason::KeptPeer { claimed: "peer1".to_owned() }));
    assert!(drain(&mut s).is_empty());
    let mut s = accept(&["peer1", "peer2"]);
    s.set_kept_peers(vec!["peer1".to_owned()]);
    s.feed(b"HAProxyS 2.1\nb\npeer2 1 1\n");
    assert!(s.is_established());
}
