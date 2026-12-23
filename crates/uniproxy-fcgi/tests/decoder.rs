//! What the proxy reads from the application: STDOUT, STDERR, END_REQUEST and management records.
use crate::common::id;
use uniproxy_fcgi::{Decoder, Event, FcgiError, Protocol};

/// One record as bytes. `pad` zero bytes follow the content.
fn rec(kind: u8, request: u16, content: &[u8], pad: u8) -> Vec<u8> {
    let mut v = vec![1, kind, (request >> 8) as u8, request as u8, (content.len() >> 8) as u8, content.len() as u8, pad, 0];
    v.extend_from_slice(content);
    v.extend(std::iter::repeat_n(0, usize::from(pad)));
    v
}

fn end(app_status: u32, proto: u8) -> Vec<u8> {
    let mut c = app_status.to_be_bytes().to_vec();
    c.extend_from_slice(&[proto, 0, 0, 0]);
    rec(3, 1, &c, 0)
}

/// What the decoder said about a whole input.
#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    events: Vec<Event>,
    done: bool,
}

/// Feeds `wire` to a fresh decoder in pieces of `chunk` bytes, the way a socket delivers it.
/// Body bytes are concatenated; every other event is kept in order.
fn run(wire: &[u8], chunk: usize) -> Result<Outcome, FcgiError> {
    let mut dec = Decoder::new(id(1));
    let mut out = Outcome { stdout: Vec::new(), stderr: Vec::new(), events: Vec::new(), done: false };
    let mut pending: Vec<u8> = Vec::new();
    for piece in wire.chunks(chunk) {
        pending.extend_from_slice(piece);
        loop {
            let step = dec.decode(&pending)?;
            match step.event {
                Some(Event::Stdout(r)) => out.stdout.extend_from_slice(&pending[r]),
                Some(Event::Stderr(r)) => out.stderr.extend_from_slice(&pending[r]),
                Some(other) => out.events.push(other),
                None => {}
            }
            pending.drain(..step.consumed);
            if step.consumed == 0 {
                break;
            }
        }
    }
    out.done = dec.is_done();
    Ok(out)
}

#[test]
fn stdout_stderr_and_end_come_in_order() {
    let mut wire = rec(6, 1, b"Status: 200 OK\r\n\r\nhi", 0);
    wire.extend(rec(7, 1, b"warn", 4));
    wire.extend(rec(6, 1, b"", 0));
    wire.extend(rec(7, 1, b"", 0));
    wire.extend(end(0, 0));
    let o = run(&wire, wire.len()).unwrap();
    assert_eq!(o.stdout, b"Status: 200 OK\r\n\r\nhi");
    assert_eq!(o.stderr, b"warn");
    assert!(o.done);
    assert_eq!(
        o.events,
        vec![
            Event::StdoutClosed,
            Event::StderrClosed,
            Event::End(uniproxy_fcgi::EndRequest { app_status: 0, protocol: Protocol::RequestComplete }),
        ]
    );
}

#[test]
fn same_result_for_every_split_of_the_input() {
    let mut wire = rec(6, 1, b"0123456789abcdef", 0);
    wire.extend(rec(7, 1, b"err", 5));
    wire.extend(rec(6, 1, b"tail", 4));
    wire.extend(end(3, 0));
    let whole = run(&wire, wire.len()).unwrap();
    for chunk in 1..=9 {
        assert_eq!(run(&wire, chunk).unwrap(), whole, "chunk {chunk}");
    }
    assert_eq!(whole.stdout, b"0123456789abcdeftail");
    assert_eq!(whole.stderr, b"err");
}

#[test]
fn a_record_larger_than_the_input_is_read_in_pieces() {
    let body = vec![b'x'; 65_535];
    let mut wire = rec(6, 1, &body, 1);
    wire.extend(end(0, 0));
    let o = run(&wire, 100).unwrap();
    assert_eq!(o.stdout.len(), 65_535);
    assert!(o.done);
    assert!(matches!(o.events.last(), Some(Event::End(_))));
}

#[test]
fn end_request_reports_status_and_protocol() {
    let wire = end(0x0102_0304, 2);
    let events = run(&wire, 3).unwrap().events;
    match &events[0] {
        Event::End(e) => {
            assert_eq!(e.app_status, 0x0102_0304);
            assert_eq!(e.protocol, Protocol::Overloaded);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_management_record_is_reported_and_skipped() {
    let mut wire = rec(42, 0, &[9; 5000], 2);
    wire.extend(rec(6, 1, b"ok", 0));
    let o = run(&wire, 1).unwrap();
    assert_eq!(o.events[0], Event::Management(42));
    assert_eq!(o.stdout, b"ok");
}

#[test]
fn wrong_version_wrong_id_and_wrong_length_are_refused() {
    let mut bad_version = rec(6, 1, b"x", 0);
    bad_version[0] = 2;
    assert_eq!(run(&bad_version, 8).unwrap_err(), FcgiError::BadVersion(2));
    assert_eq!(run(&rec(6, 2, b"x", 0), 8).unwrap_err(), FcgiError::BadRequestId(2));
    assert!(matches!(run(&rec(3, 1, b"short", 0), 8), Err(FcgiError::BadLength { kind: 3, .. })));
}

#[test]
fn an_application_may_not_send_a_request_record() {
    assert_eq!(run(&rec(4, 1, b"", 0), 8).unwrap_err(), FcgiError::UnexpectedRecord(4));
    assert_eq!(run(&rec(6, 0, b"x", 0), 8).unwrap_err(), FcgiError::UnexpectedRecord(6));
}

#[test]
fn nothing_is_read_after_end_request() {
    let mut dec = Decoder::new(id(1));
    let mut wire = end(0, 0);
    wire.extend(rec(6, 1, b"late", 0));
    let step = dec.decode(&wire).unwrap();
    assert_eq!(step.consumed, 16);
    assert!(dec.is_done());
    assert_eq!(dec.decode(&wire[16..]).unwrap().consumed, 0);
}
