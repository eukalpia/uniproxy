//! `max_total_streams`: after that many streams the server says goodbye, and the streams past
//! the limit are refused.

use crate::support;
use support::*;

use uniproxy_h2::frame::encode_ping;

const REFUSED: u32 = 0x7;

#[test]
fn the_stream_that_reaches_the_limit_is_served_and_then_a_graceful_goaway_follows() {
    let mut conn = server_with(|s| s.max_total_streams = Some(2));
    handshake(&mut conn);
    let mut client = Client::new();
    feed_all(&mut conn, &client.headers(1, GET, true)).unwrap();
    assert!(goaway_code(&take_output(&mut conn)).is_none(), "one stream is below the limit");
    feed_all(&mut conn, &client.headers(3, GET, true)).unwrap();
    let out = take_output(&mut conn);
    assert_eq!(goaway_code(&out), Some(0), "graceful: NO_ERROR");
    assert!(!conn.is_closed(), "in-flight streams finish first");
}

#[test]
fn a_stream_after_the_limit_is_refused() {
    let mut conn = server_with(|s| s.max_total_streams = Some(2));
    handshake(&mut conn);
    let mut client = Client::new();
    feed_all(&mut conn, &client.headers(1, GET, true)).unwrap();
    feed_all(&mut conn, &client.headers(3, GET, true)).unwrap();
    let out = take_output(&mut conn);
    // The client acknowledges the PING that ends the graceful part; the final GOAWAY then names
    // the last stream it may still have served.
    let ping = out.iter().find_map(|o| match o {
        Out::Ping { opaque, ack: false } => Some(*opaque),
        _ => None,
    });
    let opaque = ping.expect("a PING");
    let mut ack = Vec::new();
    encode_ping(&mut ack, true, opaque).expect("ping fits");
    feed_all(&mut conn, &ack).unwrap();
    let last = take_output(&mut conn);
    assert!(matches!(last.iter().find(|o| matches!(o, Out::GoAway { .. })), Some(Out::GoAway { last_stream_id: 3, .. })), "{last:?}");
    feed_all(&mut conn, &client.headers(5, GET, true)).unwrap();
    let out = take_output(&mut conn);
    assert_eq!(rst_code(&out, 5), Some(REFUSED), "stream 5 is past the limit");
}

#[test]
fn without_a_limit_many_streams_get_no_goaway() {
    let mut conn = server_with(|_| {});
    handshake(&mut conn);
    let mut client = Client::new();
    for i in 0..10u32 {
        feed_all(&mut conn, &client.headers(1 + 2 * i, GET, true)).unwrap();
    }
    assert!(goaway_code(&take_output(&mut conn)).is_none());
}
