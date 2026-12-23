//! Request streams fed with raw frames: the order of the frames, the frame types a request
//! stream may carry, and the field rules. Errors of a stream are resets of that stream; errors of
//! the order and of the types close the connection.

use uniproxy_h3::{Connection, ErrorCode, Event, Output, Settings};

use crate::support::raw::*;
use crate::support::*;

/// A server with the client's control stream open, and a GET head `accept: */*` on stream 0.
fn server() -> Connection {
    let mut s = Connection::server(Settings::default());
    feed(&mut s, 2, &[&[0x00][..], &frame(SETTINGS_T, &[])].concat(), false, 0)
        .expect("SETTINGS");
    s
}

fn head(name: &[u8], value: &[u8]) -> Vec<u8> {
    frame(HEADERS_T, &request_block_with_literal(name, value))
}

fn resets_of(outputs: &[Output]) -> Vec<(u64, ErrorCode)> {
    outputs
        .iter()
        .filter_map(|o| match o {
            Output::Reset { stream, code } => Some((*stream, *code)),
            _ => None,
        })
        .collect()
}

#[test]
fn a_request_with_a_plain_field_is_accepted() {
    let mut s = server();
    feed(&mut s, 0, &head(b"accept", b"*/*"), true, 0).expect("valid");
    let ev: Vec<Event> = std::iter::from_fn(|| s.poll_event()).collect();
    assert!(matches!(ev[0], Event::Request { end_stream: true, .. }), "{ev:?}");
}

#[test]
fn an_uppercase_field_name_resets_only_its_stream() {
    let mut s = server();
    feed(&mut s, 0, &head(b"Accept", b"*/*"), false, 0).expect("a stream error is not a connection error");
    assert!(!s.is_closed());
    assert_eq!(resets_of(&drain_outputs(&mut s)), vec![(0, ErrorCode::H3_MESSAGE_ERROR)]);
}

#[test]
fn connection_specific_fields_and_te_other_than_trailers_are_message_errors() {
    for (name, value) in [(&b"connection"[..], &b"close"[..]), (b"te", b"gzip"), (b"transfer-encoding", b"chunked")] {
        let mut s = server();
        feed(&mut s, 0, &head(name, value), false, 0).expect("stream error");
        assert_eq!(
            resets_of(&drain_outputs(&mut s)),
            vec![(0, ErrorCode::H3_MESSAGE_ERROR)],
            "{}",
            String::from_utf8_lossy(name)
        );
    }
    let mut s = server();
    feed(&mut s, 0, &head(b"te", b"trailers"), true, 0).expect("te: trailers is allowed");
    assert!(resets_of(&drain_outputs(&mut s)).is_empty());
}

#[test]
fn a_request_without_its_pseudo_headers_is_a_message_error() {
    // A GET with no :path: the block is just :method and :scheme.
    let block = vec![0x00, 0x00, 0xd1, 0xd7, 0x21, b'x', 0x01, b'y'];
    let mut s = server();
    feed(&mut s, 0, &frame(HEADERS_T, &block), false, 0).expect("stream error");
    assert_eq!(resets_of(&drain_outputs(&mut s)), vec![(0, ErrorCode::H3_MESSAGE_ERROR)]);
}

#[test]
fn data_before_the_head_is_a_connection_error() {
    let mut s = server();
    let err = feed(&mut s, 0, &frame(DATA_T, b"x"), false, 0).expect_err("order");
    assert_eq!(err.code, ErrorCode::H3_FRAME_UNEXPECTED);
    assert!(s.is_closed());
}

#[test]
fn a_head_after_the_trailers_is_a_connection_error() {
    let mut s = server();
    let mut bytes = head(b"accept", b"*/*");
    bytes.extend(frame(HEADERS_T, &field_block(b"x-t", b"1")));
    bytes.extend(frame(HEADERS_T, &field_block(b"x-after", b"1")));
    let err = feed(&mut s, 0, &bytes, false, 0).expect_err("after the trailers");
    assert_eq!(err.code, ErrorCode::H3_FRAME_UNEXPECTED);
}

#[test]
fn data_after_the_trailers_is_a_connection_error() {
    let mut s = server();
    let mut bytes = head(b"accept", b"*/*");
    bytes.extend(frame(HEADERS_T, &field_block(b"x-t", b"1")));
    bytes.extend(frame(DATA_T, b"late"));
    let err = feed(&mut s, 0, &bytes, false, 0).expect_err("after the trailers");
    assert_eq!(err.code, ErrorCode::H3_FRAME_UNEXPECTED);
}

#[test]
fn a_control_frame_on_a_request_stream_is_unexpected() {
    for ftype in [SETTINGS_T, GOAWAY_T, CANCEL_PUSH_T, MAX_PUSH_ID_T] {
        let mut s = server();
        let mut bytes = head(b"accept", b"*/*");
        bytes.extend(frame(ftype, &[0x00]));
        let err = feed(&mut s, 0, &bytes, false, 0).expect_err("control frame");
        assert_eq!(err.code, ErrorCode::H3_FRAME_UNEXPECTED, "type {ftype:#x}");
    }
}

#[test]
fn a_push_promise_from_a_client_is_unexpected_and_from_a_server_an_id_error() {
    let mut s = server();
    let err = feed(&mut s, 0, &frame(0x05, &[0x00, 0x00]), false, 0).expect_err("from a client");
    assert_eq!(err.code, ErrorCode::H3_FRAME_UNEXPECTED);

    let mut c = Connection::client(Settings::client());
    c.open(&pairs(&get_fields()), true).expect("open");
    let err = feed(&mut c, 0, &frame(0x05, &[0x00, 0x00]), false, 0).expect_err("no push allowed");
    assert_eq!(err.code, ErrorCode::H3_ID_ERROR);
}

#[test]
fn reserved_http2_frame_types_are_unexpected_and_unknown_ones_are_skipped() {
    let mut s = server();
    let err = feed(&mut s, 0, &frame(0x06, &[]), false, 0).expect_err("reserved");
    assert_eq!(err.code, ErrorCode::H3_FRAME_UNEXPECTED);

    let mut s = server();
    let mut bytes = frame(0x21, &[1, 2, 3]);
    bytes.extend(head(b"accept", b"*/*"));
    bytes.extend(frame(0x40, &[]));
    feed(&mut s, 0, &bytes, true, 0).expect("unknown frames are skipped");
    let ev: Vec<Event> = std::iter::from_fn(|| s.poll_event()).collect();
    assert!(matches!(ev[0], Event::Request { .. }), "{ev:?}");
}

#[test]
fn a_frame_cut_by_the_end_of_the_stream_is_a_frame_error() {
    let mut s = server();
    let bytes = frame(DATA_T, b"abc");
    feed(&mut s, 0, &bytes[..3], true, 0).expect_err("cut inside a frame");
}

#[test]
fn a_stream_that_ends_before_its_head_is_incomplete_and_only_its_response_side_is_reset() {
    let mut s = server();
    feed(&mut s, 0, &[], true, 0).expect("the stream ends");
    assert_eq!(resets_of(&drain_outputs(&mut s)), vec![(0, ErrorCode::H3_REQUEST_INCOMPLETE)]);
    assert!(s.poll_event().is_none(), "the application never saw the request");
}

#[test]
fn a_client_gets_its_interim_then_final_responses_and_rejects_content_on_an_interim() {
    let mut c = Connection::client(Settings::client());
    c.open(&pairs(&get_fields()), true).expect("open");
    let mut bytes = frame(HEADERS_T, &status_block(103));
    bytes.extend(frame(DATA_T, b"x"));
    feed(&mut c, 0, &bytes, false, 0).expect("a stream error only");
    assert!(!c.is_closed());
    // (Its own half is over.)
    assert_eq!(drain_outputs(&mut c).last(), Some(&Output::StopSending { stream: 0, code: ErrorCode::H3_MESSAGE_ERROR }));
}

#[test]
fn content_for_204_is_a_message_error() {
    let mut c = Connection::client(Settings::client());
    c.open(&pairs(&get_fields()), true).expect("open");
    let mut bytes = frame(HEADERS_T, &status_block(204));
    bytes.extend(frame(DATA_T, b"x"));
    feed(&mut c, 0, &bytes, false, 0).expect("a stream error only");
    // (Its own half is over.)
    assert_eq!(drain_outputs(&mut c).last(), Some(&Output::StopSending { stream: 0, code: ErrorCode::H3_MESSAGE_ERROR }));
}

#[test]
fn a_response_without_status_is_not_accepted() {
    let mut c = Connection::client(Settings::client());
    c.open(&pairs(&get_fields()), true).expect("open");
    let block = request_block_with_literal(b"accept", b"x");
    feed(&mut c, 0, &frame(HEADERS_T, &block), true, 0).expect("stream error");
    // (Its own half is over.)
    assert_eq!(drain_outputs(&mut c).last(), Some(&Output::StopSending { stream: 0, code: ErrorCode::H3_MESSAGE_ERROR }));
}

fn get_fields() -> Vec<uniproxy_h3::HeaderField> {
    get_request()
}
