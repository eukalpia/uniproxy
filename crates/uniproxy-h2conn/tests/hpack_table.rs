//! HPACK dynamic table size: our SETTINGS_HEADER_TABLE_SIZE and the size
//! update the peer must send after we lower it (RFC 7541 sections 4.2 and 6.3).

use crate::support;
use support::*;

use uniproxy_h2::frame::setting_id;

/// A server whose own initial SETTINGS the peer has acknowledged.
fn acked_server() -> Connection {
    let mut conn = Connection::server(Settings::default());
    handshake(&mut conn);
    feed_all(&mut conn, &Client::settings_ack()).unwrap();
    conn
}

#[test]
fn lowering_header_table_size_obliges_a_size_update_at_the_next_block() {
    let mut conn = acked_server();
    conn.set_header_table_size(0).unwrap();
    assert!(
        take_output(&mut conn).contains(&Out::Settings {
            ack: false,
            values: vec![(setting_id::HEADER_TABLE_SIZE, 0)],
        }),
        "the new size is sent in SETTINGS"
    );
    // The change takes effect when the peer ACKs it.
    feed_all(&mut conn, &Client::settings_ack()).unwrap();

    // A block without a size update is a compression error.
    let mut client = Client::new();
    let err = conn.feed(&client.headers(1, GET, true), 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::COMPRESSION_ERROR);
}

#[test]
fn lowered_table_size_is_accepted_when_the_peer_signals_it() {
    let mut conn = acked_server();
    conn.set_header_table_size(0).unwrap();
    take_output(&mut conn);
    feed_all(&mut conn, &Client::settings_ack()).unwrap();

    let mut client = Client::new();
    client.encoder().set_table_size_limit(0);
    client.encoder().set_max_table_size(0).unwrap();
    feed_all(&mut conn, &client.headers(1, GET, true)).unwrap();
    assert!(matches!(
        events(&mut conn).first(),
        Some(Event::Request { stream: 1, .. })
    ));

    // Later blocks need no further update.
    feed_all(&mut conn, &client.headers(3, GET, true)).unwrap();
    assert_eq!(events(&mut conn).len(), 1);
}

#[test]
fn size_update_above_the_advertised_limit_is_compression_error() {
    let mut conn = acked_server();
    // Size update to 8192 (above the advertised 4096): prefix 31, then 8161 in
    // varint form. Stream 1 carries the block so the error is connection-wide.
    let mut wire = Vec::new();
    uniproxy_h2::frame::encode_headers(&mut wire, 1, true, true, None, &[0x3f, 0xe1, 0x3f])
        .unwrap();
    let err = conn.feed(&wire, 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::COMPRESSION_ERROR);
}

#[test]
fn size_update_after_a_header_field_is_compression_error() {
    let mut conn = acked_server();
    let mut wire = Vec::new();
    uniproxy_h2::frame::encode_headers(&mut wire, 1, true, true, None, &[0x82, 0x20]).unwrap();
    let err = conn.feed(&wire, 0).unwrap_err();
    assert_eq!(err.code, ErrorCode::COMPRESSION_ERROR);
}

#[test]
fn raising_header_table_size_needs_no_update() {
    let mut conn = acked_server();
    conn.set_header_table_size(8192).unwrap();
    take_output(&mut conn);
    feed_all(&mut conn, &Client::settings_ack()).unwrap();
    let mut client = Client::new();
    feed_all(&mut conn, &client.headers(1, GET, true)).unwrap();
    assert!(matches!(
        events(&mut conn).first(),
        Some(Event::Request { .. })
    ));
}

#[test]
fn response_headers_use_the_dynamic_table_the_client_can_follow() {
    let mut conn = acked_server();
    let mut client = Client::new();
    feed_all(&mut conn, &client.headers(1, GET, true)).unwrap();
    events(&mut conn);
    conn.send_headers(1, &[(b":status", b"200"), (b"x-cache", b"hit")], true)
        .unwrap();
    let Out::Headers { block, .. } = take_output(&mut conn).remove(0) else {
        panic!("HEADERS expected");
    };
    assert_eq!(
        client.decode(&block),
        vec![
            (b":status".to_vec(), b"200".to_vec()),
            (b"x-cache".to_vec(), b"hit".to_vec())
        ]
    );
}

#[test]
fn initial_zero_header_table_size_allows_pre_ack_default_table_then_enforces_zero() {
    let mut conn = server_with(|s| s.header_table_size = 0);
    let mut client = Client::new();
    handshake(&mut conn);
    let req: &[(&[u8], &[u8])] = &[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":path", b"/"),
        (b":authority", b"example.com"),
        (b"x-custom", b"indexed-before-ack"),
    ];
    // Before ACKing our SETTINGS(HEADER_TABLE_SIZE=0), the peer still uses the RFC default 4096 table.
    feed_all(&mut conn, &client.headers(1, req, true)).unwrap();
    feed_all(&mut conn, &client.headers(3, req, true)).unwrap();
    let evs = events(&mut conn);
    assert_eq!(evs.len(), 2, "both pre-ACK requests must decode: {evs:?}");

    // Once the peer ACKs our initial SETTINGS, the 0-byte limit takes effect.
    feed_all(&mut conn, &Client::settings_ack()).unwrap();
    client.encoder().set_table_size_limit(0);
    feed_all(&mut conn, &client.headers(5, req, true)).unwrap();
    assert_eq!(events(&mut conn).len(), 1);
}
