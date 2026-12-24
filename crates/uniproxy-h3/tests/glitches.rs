//! What goes against the protocol is counted for the life of a connection, and so are its
//! requests: both can end it politely.

use uniproxy_h3::{AbuseLimits, Connection, ErrorCode, Output, Settings};

use crate::support::raw::*;
use crate::support::*;

fn server(threshold: u32) -> Connection {
    let abuse = AbuseLimits { glitches_threshold: threshold, ..AbuseLimits::default() };
    Connection::server(Settings { abuse, ..Settings::default() })
}

/// A request without a path.
fn malformed() -> Vec<u8> {
    frame(HEADERS_T, &field_block(b":method", b"GET"))
}

fn good() -> Vec<u8> {
    frame(HEADERS_T, &request_block_with_literal(b"x-a", b"b"))
}

/// The ids of the GOAWAY frames on the control stream.
fn goaways(s: &mut Connection) -> usize {
    drain_outputs(s).iter().filter(|o| matches!(o, Output::Data { stream: 3, data, .. } if data.first() == Some(&(GOAWAY_T as u8)))).count()
}

fn rejected(s: &mut Connection, stream: u64) -> bool {
    drain_outputs(s).contains(&Output::Reset { stream, code: ErrorCode::H3_REQUEST_REJECTED })
}

#[test]
fn malformed_requests_are_counted_however_slowly_they_come() {
    let mut s = server(4);
    drain_outputs(&mut s);
    feed(&mut s, 0, &good(), true, 0).unwrap();
    assert_eq!((s.glitches(), goaways(&mut s)), (0, 0));
    for n in 1..3 {
        feed(&mut s, u64::from(n) * 4, &malformed(), true, u64::from(n) * 60_000).unwrap();
        assert_eq!((s.glitches(), goaways(&mut s)), (n, 0));
    }
    // At 3/4 the client hears that it has to come back on another connection.
    feed(&mut s, 12, &malformed(), true, 180_000).unwrap();
    assert_eq!((s.glitches(), goaways(&mut s)), (3, 2));
    // What it has sent before it heard of that is refused, which is no glitch.
    feed(&mut s, 16, &good(), true, 180_000).unwrap();
    assert!(rejected(&mut s, 16) && s.glitches() == 3 && !s.is_closed());
}

#[test]
fn at_the_threshold_the_connection_closes() {
    let mut s = server(1);
    let e = feed(&mut s, 0, &malformed(), true, 0).unwrap_err();
    assert_eq!((e.code, s.glitches()), (ErrorCode::H3_EXCESSIVE_LOAD, 1));
}

#[test]
fn an_error_of_the_connection_is_a_glitch() {
    let mut s = server(100);
    feed(&mut s, 2, &[&[0][..], &frame(DATA_T, b"x")].concat(), false, 0).unwrap_err();
    assert_eq!(s.glitches(), 1);
}

#[test]
fn after_the_last_request_of_a_connection_no_more_are_taken() {
    let mut s = Connection::server(Settings { max_total_streams: Some(2), ..Settings::default() });
    drain_outputs(&mut s);
    feed(&mut s, 0, &good(), true, 0).unwrap();
    assert_eq!(goaways(&mut s), 0);
    feed(&mut s, 8, &good(), true, 0).unwrap();
    assert_eq!(goaways(&mut s), 2);
    // This one was sent before the last one, and came later.
    feed(&mut s, 4, &good(), true, 0).unwrap();
    assert_eq!(s.open_streams(), 3);
    feed(&mut s, 12, &good(), true, 0).unwrap();
    assert!(rejected(&mut s, 12) && !s.is_closed());
}
