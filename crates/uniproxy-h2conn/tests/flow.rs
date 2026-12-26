//! Flow control in both directions: our receive windows (the peer's DATA),
//! and the peer's windows (our DATA), with WINDOW_UPDATE and SETTINGS changes.

use crate::support;
use support::*;

use uniproxy_h2::frame::{MAX_WINDOW_SIZE, setting_id};

fn server_with_connection_window(window: u32) -> Connection {
    server_with(|s| s.connection_window_size = window)
}

#[test]
fn data_beyond_stream_window_is_stream_flow_control_error() {
    let mut conn = Connection::server(Settings::default());
    let mut client = Client::new();
    handshake(&mut conn);
    let mut wire = client.headers(1, POST, false);
    // Four full frames: 65536 bytes, one more than the 65535-byte stream window.
    wire.extend(body_frames(1, 65_536, 16_384, false));
    feed_all(&mut conn, &wire).unwrap();
    assert_eq!(
        rst_code(&take_output(&mut conn), 1),
        Some(FLOW_CONTROL_ERROR)
    );
    assert!(!conn.is_closed());
}

/// A client may send by the window of the RFC until it has seen ours (RFC 9113, section 6.9.3), and by
/// ours from then on.
#[test]
fn a_smaller_window_is_for_those_who_have_acknowledged_it() {
    let mut conn = server_with(|s| s.initial_window_size = 1000);
    let mut client = Client::new();
    let early = [Client::preface(), Client::settings(&[]), client.headers(1, POST, false), body_frames(1, 65_535, 16_384, false)].concat();
    feed_all(&mut conn, &early).unwrap();
    assert_eq!(rst_code(&take_output(&mut conn), 1), None);

    // The window is far below zero now, and what is consumed counts from there.
    feed_all(&mut conn, &[Client::settings_ack(), client.headers(3, POST, false)].concat()).unwrap();
    conn.consumed(1, 65_535);
    feed_all(&mut conn, &Client::data(1, &[0; 1000], false)).unwrap();
    assert_eq!(rst_code(&take_output(&mut conn), 1), None);
    feed_all(&mut conn, &Client::data(1, b"x", false)).unwrap();
    assert_eq!(rst_code(&take_output(&mut conn), 1), Some(FLOW_CONTROL_ERROR));

    feed_all(&mut conn, &Client::data(3, &[0; 1001], false)).unwrap();
    assert_eq!(rst_code(&take_output(&mut conn), 3), Some(FLOW_CONTROL_ERROR), "a new stream begins with ours");
}

#[test]
fn padding_counts_toward_flow_control() {
    let mut conn = Connection::server(Settings::default());
    let mut client = Client::new();
    handshake(&mut conn);
    let mut wire = client.headers(1, POST, false);
    // Each frame is 16384 bytes long: 16128 data bytes plus 255 bytes of padding
    // (the pad length is one octet). Four frames are 65536 flow bytes, more than
    // the window, although the data alone (64512 bytes) would fit.
    let data = vec![b'd'; 16_128];
    for _ in 0..4 {
        wire.extend(Client::padded_data(1, &data, 255, false));
    }
    feed_all(&mut conn, &wire).unwrap();
    assert_eq!(
        rst_code(&take_output(&mut conn), 1),
        Some(FLOW_CONTROL_ERROR)
    );
}

#[test]
fn data_beyond_connection_window_is_connection_flow_control_error() {
    let mut conn = server_with_connection_window(65_535);
    let mut client = Client::new();
    handshake(&mut conn);
    let mut wire = client.headers(1, POST, false);
    wire.extend(body_frames(1, 65_535, 16_384, false));
    wire.extend(client.headers(3, POST, false));
    wire.extend(Client::data(3, b"x", false));
    let err = conn.feed(&wire, 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::FLOW_CONTROL_ERROR);
}

#[test]
fn our_window_updates_keep_a_well_behaved_client_going() {
    let mut conn = Connection::server(Settings::default());
    let mut client = Client::new();
    handshake(&mut conn);
    feed_all(&mut conn, &client.headers(1, POST, false)).unwrap();

    // The client's view of its send windows. The stream window starts at the
    // default; the connection window starts at 1 MiB, as the server's first
    // WINDOW_UPDATE announced.
    let mut stream_window: i64 = 65_535;
    let mut conn_window: i64 = 1024 * 1024;
    let mut sent = 0usize;
    let total = 1024 * 1024;
    let mut saw_update = false;
    while sent < total {
        let n = 16_384.min(total - sent);
        let last = sent + n == total;
        let frame = Client::data(1, &vec![b'z'; n], last);
        stream_window -= n as i64;
        conn_window -= n as i64;
        assert!(
            stream_window >= 0 && conn_window >= 0,
            "client stayed inside its windows"
        );
        feed_all(&mut conn, &frame).unwrap();
        sent += n;
        for o in take_output(&mut conn) {
            if let Out::WindowUpdate { stream, increment } = o {
                saw_update = true;
                if stream == 0 {
                    conn_window += i64::from(increment);
                } else {
                    stream_window += i64::from(increment);
                }
            }
        }
        let body: usize = events(&mut conn)
            .iter()
            .map(|e| match e {
                Event::Data { data, .. } => data.len(),
                _ => 0,
            })
            .sum();
        assert!(body <= n, "events come out as the bytes arrive");
    }
    assert!(saw_update, "the server returned credit");
    assert!(!conn.is_closed());
}

#[test]
fn response_data_is_limited_by_the_peer_windows_until_updated() {
    let mut conn = Connection::server(Settings::default());
    let mut client = Client::new();
    handshake(&mut conn);
    feed_all(&mut conn, &client.headers(1, GET, true)).unwrap();
    take_output(&mut conn);
    conn.send_headers(1, RESPONSE_200, false).unwrap();
    take_output(&mut conn);

    let body = vec![b'r'; 100_000];
    assert_eq!(
        conn.send_data(1, &body, true),
        Ok(65_535),
        "limited by the 65535 windows"
    );
    assert!(conn.is_stalled());
    assert_eq!(conn.send_data(1, &body[65_535..], true), Ok(0), "blocked");

    // Stream window only: the connection window is still zero.
    feed_all(&mut conn, &Client::window_update(1, 4_000)).unwrap();
    assert!(
        events(&mut conn)
            .iter()
            .all(|e| !matches!(e, Event::Writable { .. }))
    );

    feed_all(&mut conn, &Client::window_update(0, 4_000)).unwrap();
    assert_eq!(
        events(&mut conn),
        vec![Event::Writable { stream: 1 }],
        "the stream is writable once both windows are open"
    );
    assert_eq!(conn.send_data(1, &body[65_535..], true), Ok(4_000));
    let frames = take_output(&mut conn);
    let last = frames.last().unwrap();
    assert_eq!(
        last,
        &Out::Data {
            stream: 1,
            end_stream: false,
            data: vec![b'r'; 4_000]
        },
        "END_STREAM is not set on a partial write"
    );
    assert!(conn.is_stalled(), "the rest of the body is still waiting");

    feed_all(&mut conn, &Client::window_update(0, 1_000_000)).unwrap();
    feed_all(&mut conn, &Client::window_update(1, 1_000_000)).unwrap();
    assert_eq!(events(&mut conn), vec![Event::Writable { stream: 1 }]);
    assert_eq!(conn.send_data(1, &body[69_535..], true), Ok(30_465));
    assert!(!conn.is_stalled(), "nothing waits once the body is written");
}

#[test]
fn data_frames_respect_the_peer_max_frame_size() {
    let mut conn = Connection::server(Settings::default());
    let mut client = Client::new();
    handshake(&mut conn);
    feed_all(&mut conn, &client.headers(1, GET, true)).unwrap();
    feed_all(
        &mut conn,
        &Client::settings(&[(uniproxy_h2::frame::setting_id::MAX_FRAME_SIZE, 20_000)]),
    )
    .unwrap();
    take_output(&mut conn);
    feed_all(&mut conn, &Client::window_update(0, 1_000_000)).unwrap();
    feed_all(&mut conn, &Client::window_update(1, 1_000_000)).unwrap();
    conn.send_headers(1, RESPONSE_200, false).unwrap();
    take_output(&mut conn);

    assert_eq!(conn.send_data(1, &vec![b'f'; 50_000], true), Ok(50_000));
    let out = take_output(&mut conn);
    let sizes: Vec<usize> = out
        .iter()
        .filter_map(|o| match o {
            Out::Data { data, .. } => Some(data.len()),
            _ => None,
        })
        .collect();
    assert_eq!(sizes, vec![20_000, 20_000, 10_000]);
    assert!(matches!(
        out.last(),
        Some(Out::Data {
            end_stream: true,
            ..
        })
    ));
}

#[test]
fn settings_change_of_initial_window_adjusts_open_streams() {
    let mut conn = Connection::server(Settings::default());
    let mut client = Client::new();
    handshake(&mut conn);
    feed_all(&mut conn, &client.headers(1, GET, true)).unwrap();
    events(&mut conn);
    take_output(&mut conn);
    conn.send_headers(1, RESPONSE_200, false).unwrap();
    take_output(&mut conn);

    feed_all(
        &mut conn,
        &Client::settings(&[(uniproxy_h2::frame::setting_id::INITIAL_WINDOW_SIZE, 0)]),
    )
    .unwrap();
    assert_eq!(conn.send_data(1, b"ten bytes!", false), Ok(0));

    feed_all(
        &mut conn,
        &Client::settings(&[(uniproxy_h2::frame::setting_id::INITIAL_WINDOW_SIZE, 100)]),
    )
    .unwrap();
    assert_eq!(events(&mut conn), vec![Event::Writable { stream: 1 }]);
    assert_eq!(conn.send_data(1, b"ten bytes!", false), Ok(10));
}

#[test]
fn window_overflow_on_stream_is_stream_flow_control_error() {
    let mut conn = Connection::server(Settings::default());
    let mut client = Client::new();
    handshake(&mut conn);
    feed_all(&mut conn, &client.headers(1, GET, true)).unwrap();
    take_output(&mut conn);
    conn.send_headers(1, RESPONSE_200, false).unwrap();
    take_output(&mut conn);
    feed_all(&mut conn, &Client::window_update(1, MAX_WINDOW_SIZE)).unwrap();
    assert_eq!(
        rst_code(&take_output(&mut conn), 1),
        Some(FLOW_CONTROL_ERROR)
    );
}

#[test]
fn window_overflow_on_connection_is_connection_flow_control_error() {
    let mut conn = Connection::server(Settings::default());
    handshake(&mut conn);
    let err = conn
        .feed(&Client::window_update(0, MAX_WINDOW_SIZE), 0)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::FLOW_CONTROL_ERROR);
}

#[test]
fn window_update_on_idle_stream_is_connection_protocol_error() {
    let mut conn = Connection::server(Settings::default());
    handshake(&mut conn);
    let err = conn.feed(&Client::window_update(3, 10), 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::PROTOCOL_ERROR);
}

/// Review: a client that never lets us forward its body cannot make one connection hold
/// more than the connection window, whatever the number of streams.
#[test]
fn buffered_request_data_is_bounded_by_the_connection_window() {
    use uniproxy_h2::frame::{encode_data, encode_headers};
    let mut c = uniproxy_h2conn::Connection::server(uniproxy_h2conn::Settings::default());
    let mut wire = Vec::new();
    wire.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    uniproxy_h2::frame::encode_settings(&mut wire, &[]).unwrap();
    let mut enc = uniproxy_h2::hpack::Encoder::new(4096);
    let mut total_sent: u64 = 0;
    let mut refused = false;
    for i in 0..100u32 {
        let sid = 2 * i + 1;
        let mut block = Vec::new();
        enc.encode(
            [
                (&b":method"[..], &b"POST"[..], uniproxy_h2::hpack::Indexing::Incremental),
                (b":scheme", b"https", uniproxy_h2::hpack::Indexing::Incremental),
                (b":path", b"/", uniproxy_h2::hpack::Indexing::Incremental),
                (b":authority", b"a.test", uniproxy_h2::hpack::Indexing::Incremental),
            ],
            &mut block,
        );
        encode_headers(&mut wire, sid, false, true, None, &block).unwrap();
        // Each stream sends its full 64 KiB stream window.
        for _ in 0..4 {
            encode_data(&mut wire, sid, false, &[0u8; 16384]).unwrap();
            total_sent += 16384;
        }
    }
    // Feed everything; never take events (the proxy is "stuck").
    let mut off = 0;
    while off < wire.len() {
        match c.feed(&wire[off..], 0) {
            Ok(0) => break,
            Ok(n) => off += n,
            Err(_) => {
                refused = true;
                break;
            }
        }
    }
    assert!(total_sent > 1024 * 1024, "the test must try to exceed the window");
    assert!(refused, "sending past the connection window must be a FLOW_CONTROL_ERROR");
}

/// The peer chooses the windows, so they do not bound what we hold for a peer that never reads.
#[test]
fn output_nobody_reads_is_bounded_and_streams_go_on_when_it_drains() {
    const MOST: usize = 100_000;
    let mut conn = server_with(|s| s.max_pending_output = MOST);
    let mut client = Client::new();
    handshake(&mut conn);
    let mut wire = Client::settings(&[(setting_id::INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE)]);
    wire.extend(Client::window_update(0, MAX_WINDOW_SIZE - 65_535));
    wire.extend(client.headers(1, GET, true));
    wire.extend(client.headers(3, GET, true));
    feed_all(&mut conn, &wire).unwrap();
    take_output(&mut conn);
    events(&mut conn);
    for id in [1, 3] {
        conn.send_headers(id, RESPONSE_200, false).unwrap();
    }

    let body = vec![b'x'; 10 * MOST];
    let first = conn.send_data(1, &body, true).unwrap();
    assert!(first > MOST / 2 && first <= MOST, "{first}");
    assert_eq!(conn.send_data(3, &body, true).unwrap(), 0);
    assert!(conn.is_stalled());

    // Nothing is said until half of it is gone; then both streams hear of it, once.
    conn.consume_output(1000);
    assert_eq!(events(&mut conn), []);
    conn.consume_output(MOST * 3 / 5);
    assert_eq!(events(&mut conn), [Event::Writable { stream: 1 }, Event::Writable { stream: 3 }]);

    let mut sent = [first, 0];
    let mut most = 0;
    while sent.iter().any(|&n| n < body.len()) {
        for (i, id) in [1, 3].into_iter().enumerate() {
            if sent[i] < body.len() {
                sent[i] += conn.send_data(id, &body[sent[i]..], true).unwrap();
            }
        }
        most = most.max(conn.pending_output().len());
        conn.consume_output(usize::MAX);
    }
    assert!(most <= MOST + 1000, "{most}");
    assert_eq!(conn.open_streams(), 0);
}

/// RFC 9113 section 6.9.2: a change is for the streams on which we may still send.
#[test]
fn a_new_initial_window_does_not_touch_streams_that_we_have_ended() {
    const MOST: u32 = MAX_WINDOW_SIZE;
    let (mut conn, mut client) = (Connection::server(Settings::default()), Client::new());
    handshake(&mut conn);
    feed_all(&mut conn, &client.headers(1, POST, false)).unwrap();
    conn.send_headers(1, RESPONSE_200, true).unwrap();
    // The client has given all the window there can be, and then has a larger one for new streams.
    feed_all(&mut conn, &Client::window_update(1, MOST - 65_535)).unwrap();
    feed_all(&mut conn, &Client::settings(&[(setting_id::INITIAL_WINDOW_SIZE, 1 << 20)])).unwrap();
    // Nor does it matter what more it gives.
    feed_all(&mut conn, &Client::window_update(1, MOST)).unwrap();
    feed_all(&mut conn, &Client::data(1, b"the rest", true)).unwrap();
    assert_eq!((conn.open_streams(), conn.glitches(), conn.is_closed()), (0, 0, false));
    // One on which we may still send is another matter.
    feed_all(&mut conn, &client.headers(3, POST, false)).unwrap();
    feed_all(&mut conn, &Client::window_update(3, MOST - (1 << 20))).unwrap();
    let err = conn.feed(&Client::settings(&[(setting_id::INITIAL_WINDOW_SIZE, 1 << 21)]), 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::FLOW_CONTROL_ERROR);
}

/// An end without bytes needs no window, also when a smaller one has left it below zero.
#[test]
fn an_empty_end_needs_no_window() {
    let mut conn = Connection::server(Settings { initial_window_size: 1000, ..Settings::default() });
    let mut client = Client::new();
    conn.feed(&Client::preface(), 0).unwrap();
    feed_all(&mut conn, &client.headers(1, POST, false)).unwrap();
    // Until it has our SETTINGS, a client goes by the window of the RFC.
    feed_all(&mut conn, &Client::data(1, &[7; 5000], false)).unwrap();
    feed_all(&mut conn, &Client::settings_ack()).unwrap();
    take_output(&mut conn);
    feed_all(&mut conn, &Client::data(1, &[], true)).unwrap();
    assert_eq!(rst_code(&take_output(&mut conn), 1), None);
    let last = std::iter::from_fn(|| conn.poll_event()).last();
    assert!(matches!(last, Some(Event::Data { end_stream: true, .. })), "{last:?}");
}
