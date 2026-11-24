//! Preface, SETTINGS exchange, PING, and the connection-level frame rules.

mod support;
use support::*;

use uniproxy_h2::frame::setting_id;

#[test]
fn server_queues_settings_and_connection_window_at_start() {
    let mut conn = Connection::new(ServerSettings::default());
    let out = take_output(&mut conn);
    let Out::Settings { ack, values } = &out[0] else {
        panic!("first frame must be SETTINGS, got {out:?}");
    };
    assert!(!ack);
    assert!(values.contains(&(setting_id::HEADER_TABLE_SIZE, 4096)));
    assert!(values.contains(&(setting_id::MAX_CONCURRENT_STREAMS, 100)));
    assert!(values.contains(&(setting_id::INITIAL_WINDOW_SIZE, 65_535)));
    assert!(values.contains(&(setting_id::MAX_FRAME_SIZE, 16_384)));
    assert!(values.contains(&(setting_id::MAX_HEADER_LIST_SIZE, 64 * 1024)));
    assert_eq!(
        out[1],
        Out::WindowUpdate {
            stream: 0,
            increment: 1024 * 1024 - 65_535
        },
        "connection window grows to 1 MiB"
    );
}

#[test]
fn client_settings_are_acknowledged() {
    let mut conn = Connection::new(ServerSettings::default());
    take_output(&mut conn);
    feed_all(&mut conn, &Client::preface()).unwrap();
    assert_eq!(
        take_output(&mut conn),
        vec![Out::Settings {
            ack: true,
            values: vec![]
        }]
    );
}

#[test]
fn first_frame_that_is_not_settings_is_protocol_error() {
    let mut conn = Connection::new(ServerSettings::default());
    let mut bytes = PREFACE.to_vec();
    bytes.extend(Client::ping([1; 8]));
    let err = conn.feed(&bytes, 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::PROTOCOL_ERROR);
    assert_eq!(goaway_code(&take_output(&mut conn)), Some(PROTOCOL_ERROR));
    assert!(conn.is_closed());
}

#[test]
fn preface_split_across_reads_is_consumed_once_complete() {
    let mut conn = Connection::new(ServerSettings::default());
    let bytes = Client::preface();
    assert_eq!(conn.feed(&bytes[..10], 0), Ok(0), "nothing is consumed yet");
    assert_eq!(
        conn.feed(&bytes[..24], 0),
        Ok(24),
        "a complete preface is consumed"
    );
    assert_eq!(conn.feed(&bytes[24..], 0), Ok(bytes.len() - 24));
}

#[test]
fn wrong_preface_is_rejected_on_the_first_wrong_byte() {
    let mut conn = Connection::new(ServerSettings::default());
    let err = conn.feed(b"GET ", 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn extra_settings_ack_is_protocol_error() {
    let mut conn = Connection::new(ServerSettings::default());
    handshake(&mut conn);
    feed_all(&mut conn, &Client::settings_ack()).unwrap();
    let err = conn.feed(&Client::settings_ack(), 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn ping_is_answered_with_the_same_opaque_data() {
    let mut conn = Connection::new(ServerSettings::default());
    handshake(&mut conn);
    feed_all(&mut conn, &Client::ping(*b"12345678")).unwrap();
    assert_eq!(
        take_output(&mut conn),
        vec![Out::Ping {
            ack: true,
            opaque: *b"12345678"
        }]
    );
}

#[test]
fn unknown_frame_type_is_ignored() {
    let mut conn = Connection::new(ServerSettings::default());
    handshake(&mut conn);
    feed_all(&mut conn, &Client::raw(0xfa, 0x5, 0, b"whatever")).unwrap();
    assert!(take_output(&mut conn).is_empty());
    assert!(!conn.is_closed());
}

#[test]
fn unknown_frame_type_inside_header_block_is_protocol_error() {
    let mut conn = Connection::new(ServerSettings::default());
    handshake(&mut conn);
    let block = Client::new().block(GET);
    let mut bytes = Vec::new();
    uniproxy_h2::frame::encode_headers(&mut bytes, 1, true, false, None, &block).unwrap();
    bytes.extend(Client::raw(0xfa, 0, 1, b""));
    let err = conn.feed(&bytes, 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn settings_with_out_of_range_max_frame_size_is_rejected() {
    let mut conn = Connection::new(ServerSettings::default());
    take_output(&mut conn);
    let mut bytes = PREFACE.to_vec();
    bytes.extend(Client::settings(&[(setting_id::MAX_FRAME_SIZE, 100)]));
    let err = conn.feed(&bytes, 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn partial_frame_is_not_consumed_until_it_is_complete() {
    let mut conn = Connection::new(ServerSettings::default());
    handshake(&mut conn);
    let ping = Client::ping(*b"partial!");
    // Nine header bytes and some payload: the frame is incomplete.
    assert_eq!(conn.feed(&ping[..12], 0), Ok(0));
    assert_eq!(conn.feed(&ping, 0), Ok(ping.len()));
    assert_eq!(
        take_output(&mut conn),
        vec![Out::Ping {
            ack: true,
            opaque: *b"partial!"
        }]
    );
}
