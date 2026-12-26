//! Abuse defences. Each limit has a test that stays below it and one that exceeds it.

use crate::support;
use support::*;

use uniproxy_h2::frame::{encode_headers, encode_rst_stream, flags, frame_type};

fn server() -> (Connection, Client) {
    let mut conn = Connection::server(Settings::default());
    handshake(&mut conn);
    (conn, Client::new())
}

/// The default abuse limits, so each test names the one it exercises.
fn limits() -> AbuseLimits {
    AbuseLimits::default()
}

#[test]
fn rapid_reset_over_the_limit_closes_with_enhance_your_calm() {
    let (mut conn, mut client) = server();
    let per_window = limits().peer_resets_per_window;
    for i in 0..per_window {
        let s = 1 + 2 * i;
        feed_all(&mut conn, &client.headers(s, GET, false)).unwrap();
        feed_all(&mut conn, &Client::rst(s, ErrorCode::CANCEL)).unwrap();
    }
    let s = 1 + 2 * per_window;
    let mut wire = client.headers(s, GET, false);
    wire.extend(Client::rst(s, ErrorCode::CANCEL));
    let err = conn.feed(&wire, 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::ENHANCE_YOUR_CALM);
    assert_eq!(
        goaway_code(&take_output(&mut conn)),
        Some(ENHANCE_YOUR_CALM)
    );
    assert!(conn.is_closed());
}

#[test]
fn rapid_reset_spread_over_windows_is_allowed() {
    let (mut conn, mut client) = server();
    let per_window = limits().peer_resets_per_window;
    let window = limits().window_ms;
    let mut s = 1;
    for w in 0..2u64 {
        for _ in 0..per_window {
            feed_all(&mut conn, &client.headers(s, GET, false)).unwrap();
            let rst = Client::rst(s, ErrorCode::CANCEL);
            conn.feed(&rst, w * window).unwrap();
            s += 2;
        }
    }
    assert!(!conn.is_closed());
}

#[test]
fn own_resets_for_peer_errors_over_the_limit_close_the_connection() {
    // MadeYouReset style: each invalid request makes us send RST_STREAM.
    let mut conn = server_with(|s| s.abuse.glitches_threshold = 10_000);
    let mut client = Client::new();
    handshake(&mut conn);
    let invalid: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https")];
    let per_window = limits().own_resets_per_window;
    for i in 0..per_window {
        feed_all(&mut conn, &client.headers(1 + 2 * i, invalid, true)).unwrap();
    }
    let s = 1 + 2 * per_window;
    let err = conn.feed(&client.headers(s, invalid, true), 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::ENHANCE_YOUR_CALM);
}

#[test]
fn continuation_flood_is_bounded_by_frame_count() {
    let (mut conn, mut client) = server();
    let max = limits().max_continuation_frames;
    let block = client.block(GET);
    let mut wire = Vec::new();
    encode_headers(&mut wire, 1, true, false, None, &block[..1]).unwrap();
    feed_all(&mut conn, &wire).unwrap();

    let mut failed_at = None;
    for i in 1..=max + 10 {
        let frame = Client::raw(frame_type::CONTINUATION, 0, 1, &[0x82]);
        match conn.feed(&frame, 0) {
            Ok(_) => {
                assert!(
                    conn.buffered_header_bytes() <= (i as usize) + 1,
                    "buffer grows by one byte per frame at most"
                );
            }
            Err(e) => {
                failed_at = Some((i, e.code));
                break;
            }
        }
    }
    let (at, code) = failed_at.expect("a CONTINUATION flood must fail");
    assert_eq!(
        at,
        max + 1,
        "the frame past the limit is the one that fails"
    );
    assert_eq!(code, ErrorCode::ENHANCE_YOUR_CALM);
    assert_eq!(
        goaway_code(&take_output(&mut conn)),
        Some(ENHANCE_YOUR_CALM)
    );
}

#[test]
fn header_block_byte_limit_is_enforced_before_the_block_grows() {
    let cap = 1000;
    let mut conn = server_with(|s| s.max_header_block_bytes = cap);
    let mut client = Client::new();
    handshake(&mut conn);
    let block = client.block(GET);
    let mut wire = Vec::new();
    encode_headers(&mut wire, 1, true, false, None, &block).unwrap();
    feed_all(&mut conn, &wire).unwrap();
    let filler = vec![0x82u8; 600];
    feed_all(
        &mut conn,
        &Client::raw(frame_type::CONTINUATION, 0, 1, &filler),
    )
    .unwrap();
    assert!(conn.buffered_header_bytes() <= cap);

    let err = conn
        .feed(
            &Client::raw(frame_type::CONTINUATION, flags::END_HEADERS, 1, &filler),
            0,
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ENHANCE_YOUR_CALM);
    assert!(
        conn.buffered_header_bytes() <= cap,
        "nothing past the cap is buffered"
    );
}

#[test]
fn settings_flood_is_limited() {
    let (mut conn, _client) = server();
    // The preface's SETTINGS already counts as one in this window.
    let per_window = limits().settings_per_window;
    for _ in 0..per_window - 1 {
        feed_all(&mut conn, &Client::settings(&[])).unwrap();
    }
    let err = conn.feed(&Client::settings(&[]), 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::ENHANCE_YOUR_CALM);
}

#[test]
fn ping_flood_is_limited_and_every_allowed_ping_is_answered() {
    let (mut conn, _client) = server();
    let per_window = limits().pings_per_window;
    let mut wire = Vec::new();
    for i in 0..per_window {
        wire.extend(Client::ping(u64::from(i).to_be_bytes()));
    }
    feed_all(&mut conn, &wire).unwrap();
    let acks = take_output(&mut conn)
        .iter()
        .filter(|o| matches!(o, Out::Ping { ack: true, .. }))
        .count();
    assert_eq!(acks, per_window as usize);

    let err = conn.feed(&Client::ping([0; 8]), 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::ENHANCE_YOUR_CALM);
}

#[test]
fn empty_data_flood_is_limited() {
    let (mut conn, mut client) = server();
    feed_all(&mut conn, &client.headers(1, POST, false)).unwrap();
    let per_window = limits().empty_frames_per_window;
    for _ in 0..per_window {
        feed_all(&mut conn, &Client::data(1, &[], false)).unwrap();
    }
    let err = conn.feed(&Client::data(1, &[], false), 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::ENHANCE_YOUR_CALM);
}

#[test]
fn priority_flood_is_limited() {
    let (mut conn, _client) = server();
    let per_window = limits().priority_per_window;
    let prio = [0u8, 0, 0, 0, 15];
    for _ in 0..per_window {
        feed_all(&mut conn, &Client::raw(frame_type::PRIORITY, 0, 1, &prio)).unwrap();
    }
    let err = conn
        .feed(&Client::raw(frame_type::PRIORITY, 0, 1, &prio), 0)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ENHANCE_YOUR_CALM);
}

/// The peer speaks of streams that it does not know to be over yet: with every download that ends
/// while the client grants more window for it.
#[test]
fn frames_that_cross_the_end_of_a_stream_are_no_glitches() {
    let mut conn = server_with(|s| s.abuse.glitches_threshold = 8);
    let mut client = Client::new();
    handshake(&mut conn);
    for n in 0..100 {
        let id = 1 + 2 * n;
        feed_all(&mut conn, &client.headers(id, GET, true)).unwrap();
        conn.send_headers(id, RESPONSE_200, true).unwrap();
        feed_all(&mut conn, &Client::window_update(id, 1)).unwrap();
        let mut late = Vec::new();
        encode_rst_stream(&mut late, id, ErrorCode::CANCEL).unwrap();
        conn.feed(&late, u64::from(n) * 100).unwrap();
    }
    assert_eq!((conn.glitches(), goaway_code(&take_output(&mut conn))), (0, None));
}

/// Streams that are open when the polite way has been tried still count.
/// Who has reset a stream has nothing more to say on it. Every block has to be read all the same.
#[test]
fn frames_after_the_peers_own_reset_are_glitches() {
    let (mut conn, mut client) = server();
    feed_all(&mut conn, &client.headers(1, GET, false)).unwrap();
    feed_all(&mut conn, &Client::rst(1, ErrorCode::CANCEL)).unwrap();
    let before = conn.glitches();
    feed_all(&mut conn, &client.headers(1, &[(b"x-new", b"in the table")], true)).unwrap();
    assert_eq!(conn.glitches(), before + 1);
    let err = (0..limits().glitches_threshold).find_map(|_| conn.feed(&client.headers(1, &[(b"a", b"b")], true), 0).err());
    assert_eq!(err.unwrap().code, ErrorCode::ENHANCE_YOUR_CALM);
    // One that we have reset is another matter: the frames may have crossed.
    let (mut conn, mut client) = server();
    feed_all(&mut conn, &client.headers(1, GET, false)).unwrap();
    conn.send_reset(1, ErrorCode::CANCEL).unwrap();
    let before = conn.glitches();
    feed_all(&mut conn, &client.headers(1, &[(b"a", b"b")], true)).unwrap();
    assert_eq!(conn.glitches(), before);
}

#[test]
fn repeated_headers_after_our_reset_are_glitches() {
    let (mut conn, mut client) = server();
    feed_all(&mut conn, &client.headers(1, POST, false)).unwrap();
    conn.send_reset(1, ErrorCode::CANCEL).unwrap();
    let before = conn.glitches();
    // One crossing HEADERS is tolerated; further HEADERS on the same reset stream are glitches.
    feed_all(&mut conn, &client.headers(1, &[(b"a", b"b")], false)).unwrap();
    assert_eq!(conn.glitches(), before);
    let err = (0..limits().glitches_threshold)
        .find_map(|_| conn.feed(&client.headers(1, &[(b"a", b"b")], false), 0).err());
    assert_eq!(err.expect("flood must close the connection").code, ErrorCode::ENHANCE_YOUR_CALM);
}

#[test]
fn excess_data_after_our_reset_are_glitches() {
    let (mut conn, mut client) = server();
    feed_all(&mut conn, &client.headers(1, POST, false)).unwrap();
    conn.send_reset(1, ErrorCode::CANCEL).unwrap();
    let chunk = vec![b'x'; 16_384];
    // Up to the stream receive window (65535 bytes) may have been in flight.
    let err = (0..limits().glitches_threshold + 10)
        .find_map(|_| conn.feed(&Client::data(1, &chunk, false), 0).err());
    assert_eq!(err.expect("DATA flood on locally-reset stream must close").code, ErrorCode::ENHANCE_YOUR_CALM);
}

#[test]
fn incomplete_header_block_records_start_time() {
    let (mut conn, mut client) = server();
    let block = client.block(GET);
    let mut wire = Vec::new();
    encode_headers(&mut wire, 1, true, false, None, &block[..1]).unwrap();
    conn.feed(&wire, 1_000).unwrap();
    assert_eq!(conn.incomplete_head_since(), Some(1_000));
    // Subsequent CONTINUATION frames do not reset the header start time.
    conn.feed(&Client::raw(frame_type::CONTINUATION, 0, 1, &block[1..2]), 5_000).unwrap();
    assert_eq!(conn.incomplete_head_since(), Some(1_000));
    conn.feed(&Client::raw(frame_type::CONTINUATION, flags::END_HEADERS, 1, &block[2..]), 6_000).unwrap();
    assert_eq!(conn.incomplete_head_since(), None);
}

#[test]
fn unknown_frame_flood_is_limited() {
    let (mut conn, _client) = server();
    let frame = Client::raw(0x99, 0, 0, &[]);
    let err = (0..10 * limits().empty_frames_per_window + 5)
        .find_map(|_| conn.feed(&frame, 0).err());
    assert_eq!(
        err.expect("unknown frame flood must close").code,
        ErrorCode::ENHANCE_YOUR_CALM
    );
}

#[test]
fn a_busy_client_may_give_credit_to_streams_that_have_ended() {
    let (mut conn, mut client) = server();
    // Three thousand answers in one moment, and the credit for each comes after its end.
    for stream in (1..6000).step_by(2) {
        feed_all(&mut conn, &client.headers(stream, GET, true)).unwrap();
        conn.send_headers(stream, RESPONSE_200, true).unwrap();
        conn.feed(&Client::window_update(stream, 1), 0).unwrap();
        while conn.poll_event().is_some() {}
        let sent = conn.pending_output().len();
        conn.consume_output(sent);
    }
}

#[test]
fn even_stream_id_in_window_update_and_rst_is_protocol_error() {
    let (mut conn, mut client) = server();
    feed_all(&mut conn, &client.headers(3, GET, true)).unwrap();
    let err = conn.feed(&Client::window_update(2, 1), 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::PROTOCOL_ERROR);

    let (mut conn, mut client) = server();
    feed_all(&mut conn, &client.headers(3, GET, true)).unwrap();
    let err = conn.feed(&Client::rst(2, ErrorCode::CANCEL), 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::PROTOCOL_ERROR);
}

/// A block that nobody reads leaves the table of the reader behind that of the writer: the next request
/// would have the fields of another one.
#[test]
fn a_stream_that_depends_on_itself_ends_the_connection() {
    let (mut conn, mut client) = server();
    let mut wire = client.headers(1, GET, true);
    // The same block with a priority in front: 5 bytes, of which the first 4 name the stream.
    let block = wire.split_off(9);
    let len = (block.len() + 5) as u32;
    wire[..3].copy_from_slice(&len.to_be_bytes()[1..]);
    wire[4] |= flags::PRIORITY;
    wire.extend([0, 0, 0, 1, 15]);
    wire.extend(block);
    let err = conn.feed(&wire, 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn at_the_threshold_the_connection_closes() {
    let mut conn = server_with(|s| s.abuse.glitches_threshold = 4);
    let mut client = Client::new();
    handshake(&mut conn);
    let post: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a")];
    for n in 0..4 {
        feed_all(&mut conn, &client.headers(1 + 2 * n, post, false)).unwrap();
    }
    // Trailers have no such field.
    let bad: &[(&[u8], &[u8])] = &[(b":path", b"/")];
    for n in 0..3 {
        feed_all(&mut conn, &client.headers(1 + 2 * n, bad, true)).unwrap();
    }
    assert_eq!(goaway_code(&take_output(&mut conn)), Some(NO_ERROR));
    let err = conn.feed(&client.headers(7, bad, true), 0).unwrap_err();
    assert_eq!((err.code, conn.glitches()), (ErrorCode::ENHANCE_YOUR_CALM, 4));
}

/// Messages that have to be reset are glitches, also when they come slowly.
#[test]
fn malformed_requests_are_glitches() {
    let mut conn = server_with(|s| s.abuse.glitches_threshold = 4);
    let mut client = Client::new();
    handshake(&mut conn);
    let invalid: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https")];
    let (mut at, mut stream) = (0, 1);
    let mut ask = |conn: &mut Connection, fields| {
        (at, stream) = (at + 60_000, stream + 2);
        conn.feed(&client.headers(stream - 2, fields, true), at)
    };
    ask(&mut conn, GET).unwrap();
    assert_eq!(conn.glitches(), 0);
    for n in 1..4 {
        ask(&mut conn, invalid).unwrap();
        assert_eq!(conn.glitches(), n);
    }
    // At 3/4 the peer hears that it has to come back on another connection: a stream more is
    // refused, which is no glitch.
    assert_eq!(goaway_code(&take_output(&mut conn)), Some(NO_ERROR));
    ask(&mut conn, GET).unwrap();
    assert_eq!((conn.glitches(), conn.is_closed()), (3, false));
}

/// What ends a connection counts as well: a log or a rule may ask for it afterwards.
#[test]
fn an_error_of_the_connection_is_a_glitch() {
    let (mut conn, _) = server();
    conn.feed(&Client::window_update(1, 1), 0).unwrap_err();
    conn.feed(b"more", 0).unwrap_err();
    assert_eq!(conn.glitches(), 1);
}

#[test]
fn feed_stops_when_output_is_not_drained() {
    let mut conn = server_with(|s| s.max_pending_output = 100);
    handshake(&mut conn);
    let mut wire = Vec::new();
    for _ in 0..10 {
        wire.extend(Client::ping([0; 8]));
    }
    let n = conn.feed(&wire, 0).unwrap();
    assert!(n < wire.len(), "backpressure: {n} of {}", wire.len());
    take_output(&mut conn);
    let rest = conn.feed(&wire[n..], 0).unwrap();
    assert_eq!(n + rest, wire.len());
}

#[test]
fn feed_stops_when_events_are_not_taken() {
    let mut conn = server_with(|s| s.max_pending_events = 2);
    let mut client = Client::new();
    handshake(&mut conn);
    let mut wire = Vec::new();
    for s in [1, 3, 5] {
        wire.extend(client.headers(s, GET, true));
    }
    let n = conn.feed(&wire, 0).unwrap();
    assert_eq!(conn.pending_events(), 2);
    assert!(n < wire.len());
    events(&mut conn);
    assert_eq!(conn.feed(&wire[n..], 0).unwrap(), wire.len() - n);
}

#[test]
fn settings_ack_timeout_closes_the_connection() {
    let (mut conn, _client) = server();
    conn.tick(0).unwrap();
    let late = limits().settings_ack_timeout_ms;
    conn.tick(late - 1).unwrap();
    let err = conn.tick(late).unwrap_err();
    assert_eq!(err.code, ErrorCode::SETTINGS_TIMEOUT);
    assert_eq!(goaway_code(&take_output(&mut conn)), Some(0x4));
}

#[test]
fn settings_ack_clock_starts_at_the_first_call_not_at_zero() {
    // A monotonic clock may be far from zero when the connection is accepted.
    let mut conn = Connection::server(Settings::default());
    let start = 5_000_000;
    conn.feed(&Client::preface(), start).unwrap();
    let late = start + limits().settings_ack_timeout_ms;
    conn.tick(late - 1).unwrap();
    assert!(!conn.is_closed());
    assert_eq!(
        conn.tick(late).unwrap_err().code,
        ErrorCode::SETTINGS_TIMEOUT
    );
}

#[test]
fn a_stream_of_small_messages_is_no_abuse() {
    let (mut conn, mut client) = server();
    feed_all(&mut conn, &client.headers(1, POST, false)).unwrap();
    // Twenty thousand gRPC messages of five bytes in one moment.
    for _ in 0..20_000 {
        conn.feed(&Client::data(1, &[0; 5], false), 0).unwrap();
        while let Some(event) = conn.poll_event() {
            if let Event::Data { stream, data, .. } = event {
                conn.consumed(stream, data.len());
            }
        }
        let sent = conn.pending_output().len();
        conn.consume_output(sent);
    }
    assert_eq!(conn.glitches(), 0);
}

/// `forgive`: the glitches are counted, and end the connection only when they are not forgiven any more.
#[test]
fn glitches_that_are_forgiven_end_nothing_until_that_is_over() {
    let (mut conn, mut client) = server();
    feed_all(&mut conn, &client.headers(1, GET, false)).unwrap();
    feed_all(&mut conn, &Client::rst(1, ErrorCode::CANCEL)).unwrap();
    take_output(&mut conn);
    conn.forgive(true);
    let many = limits().glitches_threshold + 10;
    for _ in 0..many {
        conn.feed(&client.headers(1, &[(b"a", b"b")], true), 0).unwrap();
    }
    assert!(conn.glitches() >= many);
    assert_eq!(goaway_code(&take_output(&mut conn)), None, "nor is it asked to go");
    conn.forgive(false);
    let err = conn.feed(&client.headers(1, &[(b"a", b"b")], true), 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::ENHANCE_YOUR_CALM);
}
