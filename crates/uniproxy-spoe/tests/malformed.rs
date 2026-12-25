//! Malformed input at the frame and session level. Each case must produce a protocol error
//! with the right status (or be ignored, where SPOE.txt 3.2.2 allows skipping) and must never
//! panic.

use crate::common;

use common::{FIN, VARINT_16384, agent_disconnect_frame, agent_hello_frame, frame};
use uniproxy_spoe::{
    ClientConfig, ClientSession, Error, Event, FrameDecoder, Message, State, StatusCode,
    decode_disconnect,
};

fn connected() -> ClientSession {
    let mut s = ClientSession::new(ClientConfig::default()).unwrap();
    let _ = s.take_outbound();
    s
}

fn ready() -> ClientSession {
    let mut s = connected();
    let ev = s.feed(&agent_hello_frame("2.0", &VARINT_16384, "pipelining"));
    assert!(matches!(ev.as_slice(), [Event::Ready(_)]));
    s.notify(
        1,
        1,
        &[Message {
            name: "m".into(),
            args: vec![],
        }],
    )
    .unwrap();
    s
}

fn fatal_status(events: &[Event]) -> StatusCode {
    match events {
        [Event::Error { status, .. }] => *status,
        other => panic!("expected one Error event, got {other:?}"),
    }
}

#[test]
fn unknown_frame_type_is_ignored_and_counted() {
    // SPOE.txt 3.2.2: unknown frames may be skipped.
    let mut s = ready();
    let events = s.feed(&frame(50, FIN, 0, 0, b"whatever"));
    assert!(events.is_empty());
    assert_eq!(s.state(), State::Ready);
    assert_eq!(s.stats().ignored_frames, 1);
}

#[test]
fn ack_with_stream_id_zero_is_invalid() {
    let mut s = ready();
    let events = s.feed(&frame(103, FIN, 0, 1, &[0x00]));
    assert_eq!(fatal_status(&events), StatusCode::INVALID);
}

#[test]
fn ack_with_frame_id_zero_is_invalid() {
    let mut s = ready();
    let events = s.feed(&frame(103, FIN, 1, 0, &[0x00]));
    assert_eq!(fatal_status(&events), StatusCode::INVALID);
}

#[test]
fn agent_hello_with_nonzero_ids_is_invalid() {
    let payload = common::agent_hello_payload("2.0", &VARINT_16384, "pipelining");
    let mut s = connected();
    assert_eq!(
        fatal_status(&s.feed(&frame(101, FIN, 1, 0, &payload))),
        StatusCode::INVALID
    );
    let mut s = connected();
    assert_eq!(
        fatal_status(&s.feed(&frame(101, FIN, 0, 1, &payload))),
        StatusCode::INVALID
    );
}

#[test]
fn ack_before_the_handshake_is_invalid() {
    let mut s = connected();
    let events = s.feed(&frame(103, FIN, 1, 1, &[0x00]));
    assert_eq!(fatal_status(&events), StatusCode::INVALID);
}

#[test]
fn second_agent_hello_is_invalid() {
    let mut s = ready();
    let events = s.feed(&agent_hello_frame("2.0", &VARINT_16384, "pipelining"));
    assert_eq!(fatal_status(&events), StatusCode::INVALID);
}

#[test]
fn truncated_varint_in_the_header_is_invalid() {
    // Body: type 103, flags FIN, sid = F0 (needs a continuation), then the body ends.
    let body = [0x67, 0x00, 0x00, 0x00, 0x01, 0xF0, 0x80];
    let mut bytes = (body.len() as u32).to_be_bytes().to_vec();
    bytes.extend(body);
    let mut s = ready();
    assert_eq!(fatal_status(&s.feed(&bytes)), StatusCode::INVALID);
}

#[test]
fn truncated_typed_value_in_an_ack_is_invalid() {
    // SET-VAR txn "v" with a UINT32 type byte and no varint.
    let p = [0x01, 0x03, 0x02, 0x01, b'v', 0x03];
    let mut s = ready();
    assert_eq!(
        fatal_status(&s.feed(&frame(103, FIN, 1, 1, &p))),
        StatusCode::INVALID
    );
}

#[test]
fn name_longer_than_the_payload_is_invalid() {
    let p = [0x01, 0x03, 0x02, 0x40, b'v'];
    let mut s = ready();
    assert_eq!(
        fatal_status(&s.feed(&frame(103, FIN, 1, 1, &p))),
        StatusCode::INVALID
    );
}

#[test]
fn reserved_data_type_in_an_ack_is_invalid() {
    let p = [0x01, 0x03, 0x02, 0x01, b'v', 0x0F];
    let mut s = ready();
    assert_eq!(
        fatal_status(&s.feed(&frame(103, FIN, 1, 1, &p))),
        StatusCode::INVALID
    );
}

#[test]
fn agent_disconnect_without_status_code_is_invalid() {
    let mut s = ready();
    let p = common::kv_str("message", "no status");
    let events = s.feed(&frame(102, FIN, 0, 0, &p));
    assert_eq!(fatal_status(&events), StatusCode::INVALID);
}

#[test]
fn agent_disconnect_status_code_must_be_an_integer() {
    let mut p = common::kv_str("status-code", "8");
    p.extend(common::kv_str("message", "x"));
    assert!(decode_disconnect(&p).is_err());
}

#[test]
fn frames_after_a_fatal_error_are_ignored_but_agent_disconnect_is_still_reported() {
    let mut s = ready();
    let first = s.feed(&frame(103, FIN, 0, 1, &[0x00]));
    assert_eq!(fatal_status(&first), StatusCode::INVALID);
    assert_eq!(s.state(), State::Closing);
    // Our DISCONNECT is queued.
    assert!(!s.take_outbound().is_empty());
    // Late ACKs are dropped.
    assert!(s.feed(&frame(103, FIN, 1, 1, &[0x00])).is_empty());
    // The agent's AGENT-DISCONNECT still ends the session cleanly.
    let events = s.feed(&agent_disconnect_frame(4, "bad frame"));
    assert_eq!(
        events,
        vec![Event::Disconnect {
            status: StatusCode::INVALID,
            message: "bad frame".into()
        }]
    );
    assert_eq!(s.state(), State::Closed);
}

#[test]
fn undecodable_agent_disconnect_is_reported_as_an_error() {
    let mut s = ready();
    let p = common::kv_str("message", "no status");
    let events = s.feed(&frame(102, FIN, 0, 0, &p));
    assert_eq!(fatal_status(&events), StatusCode::INVALID);
    assert_eq!(
        s.state(),
        State::Closing,
        "waits for the agent to close after our DISCONNECT"
    );
}

#[test]
fn bytes_fed_one_at_a_time_produce_the_same_events() {
    let mut whole = ready();
    let mut split = ready();
    let mut wire = Vec::new();
    wire.extend(frame(50, FIN, 0, 0, b"skip me"));
    wire.extend(common::frame(
        103,
        FIN,
        1,
        1,
        &[0x01, 0x03, 0x02, 0x01, b'v', 0x03, 0x05],
    ));
    let a = whole.feed(&wire);
    let mut b = Vec::new();
    for byte in &wire {
        b.extend(split.feed(std::slice::from_ref(byte)));
    }
    assert_eq!(a, b);
    assert_eq!(a.len(), 1);
}

#[test]
fn empty_input_produces_nothing() {
    let mut s = ready();
    assert!(s.feed(&[]).is_empty());
}

#[test]
fn decoder_keeps_frames_in_order_across_chunks() {
    let mut dec = FrameDecoder::new(16384);
    let a = frame(50, FIN, 0, 0, b"a");
    let b = frame(51, FIN, 0, 0, b"bb");
    let mut both = a.clone();
    both.extend(&b);
    dec.push(&both[..5]);
    assert_eq!(dec.next_frame(), Ok(None));
    dec.push(&both[5..]);
    assert_eq!(dec.next_frame().unwrap().unwrap().payload, b"a");
    assert_eq!(dec.next_frame().unwrap().unwrap().payload, b"bb");
    assert_eq!(dec.next_frame(), Ok(None));
}

#[test]
fn decoder_reports_truncated_only_through_the_frame_body() {
    // A complete length prefix with a body that cannot hold a varint: consumed and reported.
    let mut dec = FrameDecoder::new(16384);
    dec.push(&[
        0x00, 0x00, 0x00, 0x07, 0x67, 0x00, 0x00, 0x00, 0x01, 0xF0, 0x80,
    ]);
    assert!(matches!(
        dec.next_frame(),
        Err(Error::Malformed(_)) | Err(Error::Truncated)
    ));
    // The decoder is not poisoned: the next frame still decodes.
    dec.push(&frame(50, FIN, 0, 0, b"ok"));
    assert_eq!(dec.next_frame().unwrap().unwrap().payload, b"ok");
}

#[test]
fn frames_that_only_haproxy_sends_are_invalid_from_an_agent() {
    // HAPROXY-HELLO (1), HAPROXY-DISCONNECT (2) and NOTIFY (3) are sent by HAProxy.
    for kind in [1u8, 2, 3] {
        let mut s = ready();
        let events = s.feed(&frame(kind, FIN, 1, 1, b""));
        assert_eq!(fatal_status(&events), StatusCode::INVALID, "frame type {kind}");
    }
}
