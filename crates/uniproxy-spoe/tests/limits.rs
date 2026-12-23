//! Hardening: every length is bounded by max-frame-size, list counts are capped at 256, and
//! fragmented frames are refused as HAProxy 3.x does (`flt_spoe.c` / `mux_spop.c`:
//! SPOP_ERR_FRAG_NOT_SUPPORTED).

use crate::common;

use common::{VARINT_16384, agent_hello_frame, frame, kv_str, kv_u32_raw};
use uniproxy_spoe::{
    Arg, ClientConfig, ClientSession, Data, Error, Event, FrameDecoder, Message, SessionError,
    StatusCode, ack_frame, notify_frame,
};

fn connected(cfg: ClientConfig) -> ClientSession {
    let mut s = ClientSession::new(cfg).unwrap();
    let _ = s.take_outbound();
    s
}

fn ready() -> ClientSession {
    let mut s = connected(ClientConfig::default());
    let ev = s.feed(&agent_hello_frame("2.0", &VARINT_16384, "pipelining"));
    assert!(matches!(ev.as_slice(), [Event::Ready(_)]));
    s
}

fn error_status(events: &[Event]) -> Option<StatusCode> {
    match events {
        [Event::Error { status, .. }] => Some(*status),
        _ => None,
    }
}

/// A complete ACK frame carrying `n` unknown-type actions with no arguments.
fn ack_with_unknown_actions(n: usize) -> Vec<u8> {
    let mut p = Vec::new();
    for _ in 0..n {
        p.extend([0x63, 0x00]); // type 99, zero args
    }
    frame(103, common::FIN, 1, 1, &p)
}

#[test]
fn inbound_length_above_max_frame_size_is_refused_before_the_body_arrives() {
    let mut s = ready();
    // 16385 = 0x00004001 is one byte above the default 16384. Only the prefix is sent.
    let events = s.feed(&[0x00, 0x00, 0x40, 0x01]);
    assert_eq!(error_status(&events), Some(StatusCode::BAD_FRAME_SIZE));
    assert_eq!(s.state(), uniproxy_spoe::State::Closing);
}

#[test]
fn a_frame_of_exactly_max_frame_size_is_accepted_by_the_decoder() {
    let mut dec = FrameDecoder::new(16384);
    let payload = vec![0u8; 16384 - 7];
    dec.push(&frame(103, common::FIN, 1, 1, &payload));
    let f = dec.next_frame().unwrap().unwrap();
    assert_eq!(f.payload.len(), 16384 - 7);
}

#[test]
fn decoder_refuses_one_byte_over_the_limit() {
    let mut dec = FrameDecoder::new(16384);
    dec.push(&[0x00, 0x00, 0x40, 0x01]);
    assert_eq!(
        dec.next_frame(),
        Err(Error::FrameTooBig {
            len: 16385,
            max: 16384
        })
    );
    // The stream cannot be resynchronised after an oversized length: the error repeats.
    assert_eq!(
        dec.next_frame(),
        Err(Error::FrameTooBig {
            len: 16385,
            max: 16384
        })
    );
}

#[test]
fn length_below_the_fixed_header_is_malformed() {
    let mut dec = FrameDecoder::new(16384);
    // 3 bytes of body cannot hold type (1) + flags (4) + two varints.
    dec.push(&[0x00, 0x00, 0x00, 0x03, 0x67, 0x00, 0x00]);
    let frame = dec.next_frame();
    assert!(matches!(frame, Err(Error::Malformed(_))), "{frame:?}");
}

#[test]
fn negotiated_size_replaces_ours_for_inbound_frames() {
    let mut s = connected(ClientConfig::default());
    let ev = s.feed(&agent_hello_frame_with_max(&[0xF0, 0xF1, 0x00])); // 4096
    assert!(matches!(ev.as_slice(), [Event::Ready(_)]));
    // A 4097-byte frame is now too big even though 16384 is our configured limit.
    let events = s.feed(&[0x00, 0x00, 0x10, 0x01]);
    assert_eq!(error_status(&events), Some(StatusCode::BAD_FRAME_SIZE));
}

fn agent_hello_frame_with_max(max: &[u8]) -> Vec<u8> {
    agent_hello_frame("2.0", max, "pipelining")
}

#[test]
fn notify_larger_than_the_negotiated_size_is_refused_locally() {
    let mut s = connected(ClientConfig::default());
    let _ = s.feed(&agent_hello_frame_with_max(&[0xF0, 0x01])); // 256
    let big = Message {
        name: "m".to_string(),
        args: vec![Arg {
            name: String::new(),
            value: Data::Binary(vec![7; 300]),
        }],
    };
    assert!(matches!(
        s.notify(1, 1, &[big]),
        Err(SessionError::FrameTooBig { max: 256, .. })
    ));
    assert_eq!(s.outstanding(), 0, "nothing was registered");
    assert_eq!(s.state(), uniproxy_spoe::State::Ready);
}

#[test]
fn fragmented_ack_is_refused_with_status_10() {
    let mut s = ready();
    let p = [0x00u8]; // empty action list would be fine; the flag is what matters
    let events = s.feed(&frame(103, 0, 1, 1, &p));
    assert_eq!(
        error_status(&events),
        Some(StatusCode::FRAGMENTATION_NOT_SUPPORTED)
    );
}

#[test]
fn fragmented_agent_hello_is_refused_with_status_10() {
    let mut s = connected(ClientConfig::default());
    let payload = common::agent_hello_payload("2.0", &VARINT_16384, "pipelining");
    let events = s.feed(&frame(101, 0, 0, 0, &payload));
    assert_eq!(
        error_status(&events),
        Some(StatusCode::FRAGMENTATION_NOT_SUPPORTED)
    );
}

#[test]
fn ack_with_more_than_256_actions_is_invalid() {
    let mut s = ready();
    s.notify(
        1,
        1,
        &[Message {
            name: "m".into(),
            args: vec![],
        }],
    )
    .unwrap();
    let events = s.feed(&ack_with_unknown_actions(257));
    assert_eq!(error_status(&events), Some(StatusCode::INVALID));
}

#[test]
fn ack_with_exactly_256_actions_is_accepted() {
    let mut s = ready();
    s.notify(
        1,
        1,
        &[Message {
            name: "m".into(),
            args: vec![],
        }],
    )
    .unwrap();
    let events = s.feed(&ack_with_unknown_actions(256));
    assert!(matches!(events.as_slice(), [Event::Ack { actions, .. }] if actions.is_empty()));
    assert_eq!(s.stats().unknown_actions, 256);
}

#[test]
fn agent_hello_with_more_than_256_items_is_invalid() {
    let mut p = kv_str("version", "2.0");
    p.extend(kv_u32_raw("max-frame-size", &VARINT_16384));
    for i in 0..255 {
        p.extend(kv_str(&format!("x{i}"), "y")); // 257 items in total
    }
    let mut s = connected(ClientConfig::default());
    let events = s.feed(&frame(101, common::FIN, 0, 0, &p));
    assert_eq!(error_status(&events), Some(StatusCode::INVALID));
}

#[test]
fn notify_with_more_than_256_messages_is_rejected() {
    let many: Vec<Message> = (0..257)
        .map(|_| Message {
            name: "m".into(),
            args: vec![],
        })
        .collect();
    assert!(notify_frame(1, 1, &many).is_err());
    let ok: Vec<Message> = (0..256)
        .map(|_| Message {
            name: "m".into(),
            args: vec![],
        })
        .collect();
    assert!(notify_frame(1, 1, &ok).is_ok());
}

#[test]
fn notify_with_more_than_255_args_is_rejected() {
    let arg = Arg {
        name: String::new(),
        value: Data::Null,
    };
    let too_many = Message {
        name: "m".into(),
        args: vec![arg.clone(); 256],
    };
    assert!(notify_frame(1, 1, &[too_many]).is_err());
    let max = Message {
        name: "m".into(),
        args: vec![arg; 255],
    };
    assert!(notify_frame(1, 1, &[max]).is_ok());
}

#[test]
fn string_length_beyond_the_frame_is_invalid() {
    // A KV key claiming 200 bytes in a 10-byte payload.
    let mut p = vec![200u8];
    p.extend(b"version");
    p.extend([0x08, 0x01, b'2']);
    let mut s = connected(ClientConfig::default());
    let events = s.feed(&frame(101, common::FIN, 0, 0, &p));
    assert_eq!(error_status(&events), Some(StatusCode::INVALID));
}

#[test]
fn max_frame_size_config_is_bounded() {
    let at_limit = ClientConfig {
        max_frame_size: 16 * 1024 * 1024,
        ..ClientConfig::default()
    };
    assert!(ClientSession::new(at_limit).is_ok());
    let over = ClientConfig {
        max_frame_size: 16 * 1024 * 1024 + 1,
        ..ClientConfig::default()
    };
    assert!(ClientSession::new(over).is_err());
}

#[test]
fn ack_frame_builder_does_not_leak_large_lengths() {
    // The builder is used by test agents; it refuses more than 256 actions too.
    let many: Vec<uniproxy_spoe::Action> = (0..257)
        .map(|_| uniproxy_spoe::Action::UnsetVar {
            scope: uniproxy_spoe::Scope::Txn,
            name: "x".into(),
        })
        .collect();
    assert!(ack_frame(1, 1, &many).is_err());
}
