//! The control stream and the unidirectional streams, fed with raw bytes as a hostile peer would
//! send them: SETTINGS first and once, frame types per stream, stream types, GOAWAY ids, QPACK
//! instructions.

use uniproxy_h3::{Connection, ErrorCode, Output, Settings};

use crate::support::feed;
use crate::support::raw::*;

/// A server with its client's control stream (id 2) open and SETTINGS sent.
fn server_with_settings(payload: &[u8]) -> Connection {
    let mut s = Connection::server(Settings::default());
    let mut bytes = vec![0x00];
    bytes.extend(frame(SETTINGS_T, payload));
    feed(&mut s, 2, &bytes, false, 0).expect("SETTINGS is valid");
    s
}

fn error_of(r: Result<usize, uniproxy_h3::ConnError>) -> ErrorCode {
    r.expect_err("a connection error").code
}

#[test]
fn settings_as_the_first_frame_are_accepted() {
    let s = server_with_settings(&[]);
    assert!(!s.is_closed());
    assert_eq!(s.takes_connect_protocol(), Some(false));
}

#[test]
fn a_first_frame_that_is_not_settings_is_missing_settings() {
    let mut s = Connection::server(Settings::default());
    let mut bytes = vec![0x00];
    bytes.extend(frame(GOAWAY_T, &[0]));
    assert_eq!(error_of(feed(&mut s, 2, &bytes, false, 0)), ErrorCode::H3_MISSING_SETTINGS);
}

#[test]
fn a_second_settings_frame_is_unexpected() {
    let mut s = server_with_settings(&[]);
    assert_eq!(
        error_of(feed(&mut s, 2, &frame(SETTINGS_T, &[]), false, 0)),
        ErrorCode::H3_FRAME_UNEXPECTED
    );
}

#[test]
fn a_setting_twice_is_a_settings_error() {
    let mut s = Connection::server(Settings::default());
    let mut bytes = vec![0x00];
    bytes.extend(frame(SETTINGS_T, &[0x06, 0x00, 0x06, 0x01]));
    assert_eq!(error_of(feed(&mut s, 2, &bytes, false, 0)), ErrorCode::H3_SETTINGS_ERROR);
}

#[test]
fn a_reserved_http2_setting_is_a_settings_error() {
    let mut s = Connection::server(Settings::default());
    let mut bytes = vec![0x00];
    bytes.extend(frame(SETTINGS_T, &[0x04, 0x00]));
    assert_eq!(error_of(feed(&mut s, 2, &bytes, false, 0)), ErrorCode::H3_SETTINGS_ERROR);
}

#[test]
fn connect_protocol_above_one_is_a_settings_error() {
    let mut s = Connection::server(Settings::default());
    let mut bytes = vec![0x00];
    bytes.extend(frame(SETTINGS_T, &[0x08, 0x02]));
    assert_eq!(error_of(feed(&mut s, 2, &bytes, false, 0)), ErrorCode::H3_SETTINGS_ERROR);
}

#[test]
fn a_settings_frame_that_is_too_long_is_refused_before_it_is_stored() {
    let mut s = Connection::server(Settings::default());
    let mut bytes = vec![0x00];
    // Announced length only: the payload need not come for the refusal.
    bytes.push(SETTINGS_T as u8);
    bytes.extend_from_slice(&[0x80, 0x00, 0x10, 0x00]); // 4096 as a 4-byte varint
    assert_eq!(error_of(feed(&mut s, 2, &bytes, false, 0)), ErrorCode::H3_EXCESSIVE_LOAD);
}

#[test]
fn data_on_the_control_stream_is_unexpected() {
    let mut s = server_with_settings(&[]);
    assert_eq!(
        error_of(feed(&mut s, 2, &frame(0x00, b"x"), false, 0)),
        ErrorCode::H3_FRAME_UNEXPECTED
    );
}

#[test]
fn the_control_stream_may_not_end() {
    let mut s = server_with_settings(&[]);
    assert_eq!(
        error_of(feed(&mut s, 2, &[], true, 0)),
        ErrorCode::H3_CLOSED_CRITICAL_STREAM
    );
}

#[test]
fn a_peer_that_resets_its_control_stream_is_closed() {
    let mut s = server_with_settings(&[]);
    let err = s.on_reset(2, ErrorCode::H3_NO_ERROR, 0).expect_err("critical");
    assert_eq!(err.code, ErrorCode::H3_CLOSED_CRITICAL_STREAM);
}

#[test]
fn a_second_control_stream_is_a_stream_creation_error() {
    let mut s = server_with_settings(&[]);
    assert_eq!(
        error_of(feed(&mut s, 6, &[0x00], false, 0)),
        ErrorCode::H3_STREAM_CREATION_ERROR
    );
}

#[test]
fn a_push_stream_from_a_client_is_a_stream_creation_error() {
    let mut s = Connection::server(Settings::default());
    assert_eq!(
        error_of(feed(&mut s, 6, &[0x01, 0x00], false, 0)),
        ErrorCode::H3_STREAM_CREATION_ERROR
    );
}

#[test]
fn a_push_stream_from_a_server_is_an_id_error_for_the_client() {
    let mut c = Connection::client(Settings::client());
    // A server's unidirectional stream: id 3, type 1.
    assert_eq!(error_of(feed(&mut c, 3, &[0x01, 0x00], false, 0)), ErrorCode::H3_ID_ERROR);
}

#[test]
fn an_unknown_stream_type_is_stopped_and_not_an_error() {
    let mut s = server_with_settings(&[]);
    assert!(feed(&mut s, 10, &[0x21, 0x01, 0x02], false, 0).is_ok());
    assert!(!s.is_closed());
    let stopped = drain_outputs(&mut s).into_iter().any(|o| matches!(
        o,
        Output::StopSending { stream: 10, code } if code == ErrorCode::H3_STREAM_CREATION_ERROR
    ));
    assert!(stopped, "stop sending with H3_STREAM_CREATION_ERROR");
}

#[test]
fn an_encoder_instruction_on_the_encoder_stream_is_an_encoder_error() {
    let mut s = server_with_settings(&[]);
    // Type 2 (QPACK encoder) on stream 6, then an insert with a name reference.
    assert_eq!(
        error_of(feed(&mut s, 6, &[0x02, 0x80], false, 0)),
        ErrorCode::QPACK_ENCODER_STREAM_ERROR
    );
}

#[test]
fn set_capacity_zero_on_the_encoder_stream_is_accepted() {
    let mut s = server_with_settings(&[]);
    assert!(feed(&mut s, 6, &[0x02, 0x20, 0x20], false, 0).is_ok());
}

#[test]
fn a_section_acknowledgment_on_the_decoder_stream_is_a_decoder_error() {
    let mut s = server_with_settings(&[]);
    assert_eq!(
        error_of(feed(&mut s, 10, &[0x03, 0x81], false, 0)),
        ErrorCode::QPACK_DECODER_STREAM_ERROR
    );
}

#[test]
fn goaway_ids_may_not_grow() {
    let mut s = server_with_settings(&[]);
    let mut bytes = frame(GOAWAY_T, &[0x05]);
    bytes.extend(frame(GOAWAY_T, &[0x09]));
    assert_eq!(error_of(feed(&mut s, 2, &bytes, false, 0)), ErrorCode::H3_ID_ERROR);
}

#[test]
fn a_server_goaway_names_a_request_stream() {
    let mut c = Connection::client(Settings::client());
    let mut bytes = vec![0x00];
    bytes.extend(frame(SETTINGS_T, &[]));
    bytes.extend(frame(GOAWAY_T, &[0x05]));
    assert_eq!(error_of(feed(&mut c, 3, &bytes, false, 0)), ErrorCode::H3_ID_ERROR);
}

#[test]
fn a_cancel_push_is_an_id_error_because_no_push_was_allowed() {
    let mut c = Connection::client(Settings::client());
    let mut bytes = vec![0x00];
    bytes.extend(frame(SETTINGS_T, &[]));
    bytes.extend(frame(0x03, &[0x00]));
    assert_eq!(error_of(feed(&mut c, 3, &bytes, false, 0)), ErrorCode::H3_ID_ERROR);
}

#[test]
fn a_client_may_not_send_max_push_id_to_a_client() {
    let mut c = Connection::client(Settings::client());
    let mut bytes = vec![0x00];
    bytes.extend(frame(SETTINGS_T, &[]));
    bytes.extend(frame(MAX_PUSH_ID_T, &[0x01]));
    assert_eq!(error_of(feed(&mut c, 3, &bytes, false, 0)), ErrorCode::H3_FRAME_UNEXPECTED);
}

#[test]
fn a_reserved_http2_frame_on_the_control_stream_is_unexpected() {
    let mut s = server_with_settings(&[]);
    assert_eq!(
        error_of(feed(&mut s, 2, &frame(0x02, &[]), false, 0)),
        ErrorCode::H3_FRAME_UNEXPECTED
    );
}

#[test]
fn unknown_frames_on_the_control_stream_are_skipped() {
    let mut s = server_with_settings(&[]);
    let payload = vec![0x55; 1000];
    assert!(feed(&mut s, 2, &frame(0x21, &payload), false, 0).is_ok());
    assert!(!s.is_closed());
}

#[test]
fn a_peer_asking_us_to_stop_our_control_stream_is_closed() {
    let mut s = server_with_settings(&[]);
    // The server's control stream is id 3.
    let err = s.on_stop_sending(3, ErrorCode::H3_NO_ERROR, 0).expect_err("critical");
    assert_eq!(err.code, ErrorCode::H3_CLOSED_CRITICAL_STREAM);
}

#[test]
fn our_own_streams_are_announced_in_order_with_their_types() {
    let mut s = Connection::server(Settings::default());
    let mut opens = Vec::new();
    let mut types = Vec::new();
    while let Some(o) = s.poll_output() {
        match o {
            Output::Open { stream } => opens.push(stream),
            Output::Data { stream, data, .. } => types.push((stream, data[0])),
            _ => {}
        }
    }
    assert_eq!(opens, vec![3, 7, 11]);
    assert_eq!(types[0], (3, 0x00), "control stream starts with its type");
    assert_eq!(types[1], (7, 0x02));
    assert_eq!(types[2], (11, 0x03));
}

#[test]
fn a_client_sends_its_settings_with_qpack_capacity_zero() {
    let mut c = Connection::client(Settings::client());
    let mut payload = bytes::Bytes::new();
    while let Some(o) = c.poll_output() {
        if let Output::Data { stream: 2, data, .. } = o {
            payload = data;
        }
    }
    // Type 0x00, then a SETTINGS frame; its first pair is QPACK_MAX_TABLE_CAPACITY = 0.
    assert_eq!(payload[0], 0x00);
    assert_eq!(payload[1], 0x04);
    assert_eq!(&payload[3..5], &[0x01, 0x00]);
}
