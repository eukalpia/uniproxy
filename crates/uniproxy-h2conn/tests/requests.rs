//! Request side: HEADERS, DATA, trailers, CONTINUATION, stream ids, content-length,
//! and the connection and stream errors that the RFC attaches to them.

use crate::support;
use support::*;

use uniproxy_h2::frame::{encode_headers, flags, frame_type};

fn get_fields() -> uniproxy_h2::Fields {
    GET.iter().copied().collect()
}

fn server() -> (Connection, Client) {
    let mut conn = Connection::server(Settings::default());
    let client = Client::new();
    handshake(&mut conn);
    (conn, client)
}

#[test]
fn simple_get_yields_request_event() {
    let (mut conn, mut client) = server();
    feed_all(&mut conn, &client.headers(1, GET, true)).unwrap();
    assert_eq!(
        events(&mut conn),
        vec![Event::Request {
            stream: 1,
            headers: get_fields(),
            end_stream: true
        }]
    );
}

#[test]
fn post_body_split_across_frames_yields_data_events() {
    let (mut conn, mut client) = server();
    let mut wire = client.headers(1, POST, false);
    wire.extend(Client::data(1, &[b'a'; 5000], false));
    wire.extend(Client::data(1, &[b'b'; 3000], true));
    feed_all(&mut conn, &wire).unwrap();
    let ev = events(&mut conn);
    assert!(matches!(
        ev[0],
        Event::Request {
            stream: 1,
            end_stream: false,
            ..
        }
    ));
    assert_eq!(
        ev[1],
        Event::Data {
            stream: 1,
            data: vec![b'a'; 5000],
            end_stream: false
        }
    );
    assert_eq!(
        ev[2],
        Event::Data {
            stream: 1,
            data: vec![b'b'; 3000],
            end_stream: true
        }
    );
    assert_eq!(ev.len(), 3);
}

const WEBSOCKET: &[(&[u8], &[u8])] = &[
    (b":method", b"CONNECT"),
    (b":protocol", b"websocket"),
    (b":scheme", b"https"),
    (b":path", b"/chat"),
    (b":authority", b"example.test"),
];

/// RFC 8441: only where the server has said so.
#[test]
fn a_stream_for_another_protocol_is_opened_where_it_is_announced() {
    use uniproxy_h2::frame::setting_id::ENABLE_CONNECT_PROTOCOL;
    for announced in [false, true] {
        let mut conn = Connection::server(Settings { connect_protocol: announced, ..Settings::default() });
        let out = handshake(&mut conn);
        let Out::Settings { values, .. } = &out[0] else { panic!("{out:?}") };
        assert_eq!(values.contains(&(ENABLE_CONNECT_PROTOCOL, 1)), announced);
        assert!(announced || values.iter().all(|(id, _)| *id != ENABLE_CONNECT_PROTOCOL));
        let mut client = Client::new();
        feed_all(&mut conn, &client.headers(1, WEBSOCKET, false)).unwrap();
        let ev = events(&mut conn);
        if announced {
            assert!(matches!(&ev[..], [Event::Request { stream: 1, headers, end_stream: false }] if headers.iter().nth(1) == Some((b":protocol", b"websocket"))), "{ev:?}");
        } else {
            assert!(ev.iter().all(|e| !matches!(e, Event::Request { .. })), "{ev:?}");
            assert_eq!(rst_code(&take_output(&mut conn), 1), Some(PROTOCOL_ERROR));
        }
        // A length would say that a body follows.
        let sized = [WEBSOCKET, &[(b"content-length", b"3")]].concat();
        feed_all(&mut conn, &client.headers(3, &sized, false)).unwrap();
        assert_eq!(rst_code(&take_output(&mut conn), 3), Some(PROTOCOL_ERROR));
    }
}

#[test]
fn request_without_path_is_stream_protocol_error() {
    let (mut conn, mut client) = server();
    let no_path: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https")];
    feed_all(&mut conn, &client.headers(1, no_path, true)).unwrap();
    assert_eq!(rst_code(&take_output(&mut conn), 1), Some(PROTOCOL_ERROR));
    // The application never saw this request, so there is nothing to report.
    assert_eq!(events(&mut conn), vec![]);
    assert!(
        !conn.is_closed(),
        "a stream error keeps the connection open"
    );
}

#[test]
fn invalid_connection_specific_field_is_stream_error() {
    let (mut conn, mut client) = server();
    let fields: &[(&[u8], &[u8])] = &[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":path", b"/"),
        (b"connection", b"close"),
    ];
    feed_all(&mut conn, &client.headers(1, fields, true)).unwrap();
    assert_eq!(rst_code(&take_output(&mut conn), 1), Some(PROTOCOL_ERROR));
}

#[test]
fn uppercase_field_name_is_stream_error() {
    let (mut conn, mut client) = server();
    let fields: &[(&[u8], &[u8])] = &[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":path", b"/"),
        (b"X-Upper", b"1"),
    ];
    feed_all(&mut conn, &client.headers(1, fields, true)).unwrap();
    assert_eq!(rst_code(&take_output(&mut conn), 1), Some(PROTOCOL_ERROR));
}

#[test]
fn trailers_yield_trailers_event() {
    let (mut conn, mut client) = server();
    let mut wire = client.headers(1, POST, false);
    wire.extend(Client::data(1, b"body", false));
    let trailers: &[(&[u8], &[u8])] = &[(b"x-checksum", b"abc")];
    wire.extend(client.headers(1, trailers, true));
    feed_all(&mut conn, &wire).unwrap();
    let ev = events(&mut conn);
    assert_eq!(
        ev.last().unwrap(),
        &Event::Trailers {
            stream: 1,
            headers: fields(&[("x-checksum", "abc")])
        }
    );
}

#[test]
fn trailers_without_end_stream_are_stream_error() {
    let (mut conn, mut client) = server();
    let mut wire = client.headers(1, POST, false);
    wire.extend(client.headers(1, &[(b"x-late", b"1")], false));
    feed_all(&mut conn, &wire).unwrap();
    assert_eq!(rst_code(&take_output(&mut conn), 1), Some(PROTOCOL_ERROR));
}

#[test]
fn headers_split_into_continuation_frames_yield_one_request() {
    let (mut conn, mut client) = server();
    let fields: &[(&[u8], &[u8])] = &[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":path", b"/long"),
        (b":authority", b"example.test"),
        (b"x-long", &[b'v'; 300]),
    ];
    // 40-byte pieces: about 8 CONTINUATION frames, well inside the limit of 32.
    feed_all(&mut conn, &client.headers_split(1, fields, true, 40)).unwrap();
    let ev = events(&mut conn);
    assert_eq!(ev.len(), 1);
    let Event::Request {
        headers,
        end_stream,
        ..
    } = &ev[0]
    else {
        panic!("expected Request, got {ev:?}");
    };
    assert!(end_stream);
    assert_eq!(headers.iter().last().unwrap().1, [b'v'; 300]);
}

#[test]
fn continuation_on_a_different_stream_is_protocol_error() {
    let (mut conn, mut client) = server();
    let block = client.block(GET);
    let mut wire = Vec::new();
    encode_headers(&mut wire, 1, true, false, None, &block[..3]).unwrap();
    wire.extend(Client::raw(
        frame_type::CONTINUATION,
        flags::END_HEADERS,
        3,
        &block[3..],
    ));
    let err = conn.feed(&wire, 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn new_headers_while_a_block_is_open_is_protocol_error() {
    let (mut conn, mut client) = server();
    let block = client.block(GET);
    let mut wire = Vec::new();
    encode_headers(&mut wire, 1, true, false, None, &block[..3]).unwrap();
    wire.extend(client.headers(3, GET, true));
    let err = conn.feed(&wire, 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn ping_during_a_header_block_is_protocol_error() {
    let (mut conn, mut client) = server();
    let block = client.block(GET);
    let mut wire = Vec::new();
    encode_headers(&mut wire, 1, true, false, None, &block).unwrap();
    wire.extend(Client::ping([0; 8]));
    let err = conn.feed(&wire, 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn continuation_without_open_block_is_protocol_error() {
    let (mut conn, _client) = server();
    let wire = Client::raw(frame_type::CONTINUATION, flags::END_HEADERS, 1, b"");
    let err = conn.feed(&wire, 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn even_stream_id_is_connection_protocol_error() {
    let (mut conn, mut client) = server();
    let err = conn.feed(&client.headers(2, GET, true), 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn decreasing_stream_id_is_connection_protocol_error() {
    let (mut conn, mut client) = server();
    let mut wire = client.headers(5, GET, true);
    wire.extend(client.headers(3, GET, true));
    let err = conn.feed(&wire, 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn data_on_idle_stream_is_connection_protocol_error() {
    let (mut conn, _client) = server();
    let err = conn.feed(&Client::data(1, b"x", false), 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn rst_stream_on_idle_stream_is_connection_protocol_error() {
    let (mut conn, _client) = server();
    let err = conn
        .feed(&Client::rst(1, ErrorCode::CANCEL), 0)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn data_after_client_end_stream_is_stream_closed() {
    let (mut conn, mut client) = server();
    let mut wire = client.headers(1, GET, true);
    wire.extend(Client::data(1, b"late", false));
    feed_all(&mut conn, &wire).unwrap();
    assert_eq!(rst_code(&take_output(&mut conn), 1), Some(STREAM_CLOSED));
    assert!(!conn.is_closed());
}

#[test]
fn peer_rst_stream_produces_reset_event_by_peer() {
    let (mut conn, mut client) = server();
    let mut wire = client.headers(1, GET, false);
    wire.extend(Client::rst(1, ErrorCode::CANCEL));
    feed_all(&mut conn, &wire).unwrap();
    let ev = events(&mut conn);
    assert_eq!(
        ev.last().unwrap(),
        &Event::Reset {
            stream: 1,
            code: ErrorCode::CANCEL,
            by_peer: true
        }
    );
    assert_eq!(conn.open_streams(), 0);
}

#[test]
fn peer_goaway_produces_event() {
    let (mut conn, _client) = server();
    let mut wire = Vec::new();
    uniproxy_h2::frame::encode_goaway(&mut wire, 0, ErrorCode::NO_ERROR, b"bye").unwrap();
    feed_all(&mut conn, &wire).unwrap();
    assert_eq!(
        events(&mut conn),
        vec![Event::GoAway {
            last_stream_id: 0,
            code: ErrorCode::NO_ERROR
        }]
    );
}

#[test]
fn push_promise_from_client_is_protocol_error() {
    let (mut conn, _client) = server();
    let mut wire = Vec::new();
    uniproxy_h2::frame::encode_push_promise(&mut wire, 1, true, 2, &[0x82]).unwrap();
    let err = conn.feed(&wire, 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn invalid_hpack_block_is_connection_compression_error() {
    let (mut conn, _client) = server();
    let mut wire = Vec::new();
    encode_headers(&mut wire, 1, true, true, None, &[0x80]).unwrap(); // index 0
    let err = conn.feed(&wire, 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::COMPRESSION_ERROR);
}

#[test]
fn content_length_matching_the_body_is_accepted() {
    let (mut conn, mut client) = server();
    let fields: &[(&[u8], &[u8])] = &[
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":path", b"/"),
        (b"content-length", b"3"),
    ];
    let mut wire = client.headers(1, fields, false);
    wire.extend(Client::data(1, b"abc", true));
    feed_all(&mut conn, &wire).unwrap();
    assert!(take_output(&mut conn).is_empty());
    assert!(matches!(
        events(&mut conn).last(),
        Some(Event::Data {
            end_stream: true,
            ..
        })
    ));
}

#[test]
fn content_length_exceeded_resets_stream() {
    let (mut conn, mut client) = server();
    let fields: &[(&[u8], &[u8])] = &[
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":path", b"/"),
        (b"content-length", b"3"),
    ];
    let mut wire = client.headers(1, fields, false);
    wire.extend(Client::data(1, b"abcd", false));
    feed_all(&mut conn, &wire).unwrap();
    assert_eq!(rst_code(&take_output(&mut conn), 1), Some(PROTOCOL_ERROR));
    assert!(!conn.is_closed());
}

#[test]
fn content_length_not_reached_at_end_resets_stream() {
    let (mut conn, mut client) = server();
    let fields: &[(&[u8], &[u8])] = &[
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":path", b"/"),
        (b"content-length", b"10"),
    ];
    let mut wire = client.headers(1, fields, false);
    wire.extend(Client::data(1, b"abc", true));
    feed_all(&mut conn, &wire).unwrap();
    assert_eq!(rst_code(&take_output(&mut conn), 1), Some(PROTOCOL_ERROR));
}

#[test]
fn malformed_content_length_resets_stream() {
    let (mut conn, mut client) = server();
    let fields: &[(&[u8], &[u8])] = &[
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":path", b"/"),
        (b"content-length", b"3x"),
    ];
    feed_all(&mut conn, &client.headers(1, fields, true)).unwrap();
    assert_eq!(rst_code(&take_output(&mut conn), 1), Some(PROTOCOL_ERROR));
}

#[test]
fn request_fields_come_out_in_wire_order_with_pseudo_first() {
    let (mut conn, mut client) = server();
    let fields: &[(&[u8], &[u8])] = &[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":path", b"/a"),
        (b"accept", b"*/*"),
        (b"x-b", b"2"),
    ];
    feed_all(&mut conn, &client.headers(1, fields, true)).unwrap();
    let Some(Event::Request { headers, .. }) = events(&mut conn).into_iter().next() else {
        panic!("request expected");
    };
    let names: Vec<&[u8]> = headers.iter().map(|(n, _)| n).collect();
    assert_eq!(
        names,
        [&b":method"[..], b":scheme", b":path", b"accept", b"x-b"]
    );
}

#[test]
fn stream_level_error_inside_an_open_block_is_connection_error() {
    // A HEADERS whose priority depends on itself is a stream error on its own,
    // but it arrives while another stream's block is open: that is a connection error.
    let (mut conn, mut client) = server();
    let block = client.block(GET);
    let mut wire = Vec::new();
    encode_headers(&mut wire, 1, true, false, None, &block[..2]).unwrap();
    let self_dep = uniproxy_h2::frame::Priority {
        exclusive: false,
        dependency: 3,
        weight: 0,
    };
    encode_headers(&mut wire, 3, true, true, Some(self_dep), &block).unwrap();
    let err = conn.feed(&wire, 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn header_list_over_our_limit_is_compression_error() {
    // The HPACK decoder enforces SETTINGS_MAX_HEADER_LIST_SIZE while decoding.
    let mut conn = server_with(|s| s.max_header_list_size = 1000);
    let mut client = Client::new();
    handshake(&mut conn);
    let big = vec![b'v'; 2000];
    let fields: &[(&[u8], &[u8])] = &[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":path", b"/"),
        (b"x-big", &big),
    ];
    let err = conn.feed(&client.headers(1, fields, true), 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::COMPRESSION_ERROR);
}

/// Others keep a length in a signed number: what does not fit there is no length, as with HTTP/1.1.
#[test]
fn a_length_that_no_signed_number_holds_is_refused() {
    let head = |length: &'static [u8]| [POST, &[(b"content-length", length)]].concat();
    let (mut conn, mut client) = server();
    feed_all(&mut conn, &client.headers(1, &head(b"9223372036854775807"), false)).unwrap();
    assert_eq!(rst_code(&take_output(&mut conn), 1), None);
    for (stream, length) in [(3, &b"9223372036854775808"[..]), (5, b"18446744073709551615")] {
        feed_all(&mut conn, &client.headers(stream, &head(length), false)).unwrap();
        assert_eq!(rst_code(&take_output(&mut conn), stream), Some(PROTOCOL_ERROR));
    }
}

/// RFC 9113 section 5.1: nothing but a head or a priority may come on a stream that nobody has opened, and
/// nothing is sent on it (6.4). Clients open the odd ones only.
#[test]
fn a_malformed_frame_on_a_stream_that_was_never_opened_ends_the_connection() {
    use uniproxy_h2::frame::frame_type::{DATA, PRIORITY, WINDOW_UPDATE};
    let malformed = |stream| {
        [
            Client::raw(DATA, flags::PADDED, stream, &[]),
            Client::raw(PRIORITY, 0, stream, &[0; 4]),
            Client::raw(WINDOW_UPDATE, 0, stream, &[0; 4]),
        ]
    };
    for stream in [2, 9] {
        for frame in malformed(stream) {
            let (mut conn, mut client) = server();
            feed_all(&mut conn, &client.headers(3, GET, false)).unwrap();
            conn.feed(&frame, 0).unwrap_err();
            let out = take_output(&mut conn);
            assert!(!out.iter().any(|o| matches!(o, Out::RstStream { .. })), "{out:?}");
            assert!(goaway_code(&out).is_some());
        }
    }
    // One that is open is reset, and the others go on.
    for frame in &malformed(3)[1..] {
        let (mut conn, mut client) = server();
        feed_all(&mut conn, &client.headers(3, GET, false)).unwrap();
        feed_all(&mut conn, frame).unwrap();
        assert!(rst_code(&take_output(&mut conn), 3).is_some());
        assert!(!conn.is_closed());
    }
}

#[test]
fn data_on_an_even_stream_is_a_protocol_error() {
    let (mut conn, mut client) = server();
    feed_all(&mut conn, &client.headers(5, GET, true)).unwrap();
    let err = conn.feed(&Client::data(2, b"x", false), 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::PROTOCOL_ERROR);
}
