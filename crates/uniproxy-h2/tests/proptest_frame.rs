//! Property tests for the frame codec: round trips and no-panic on arbitrary input.

use proptest::prelude::*;
use uniproxy_h2::ErrorCode;
use uniproxy_h2::frame::{
    DEFAULT_MAX_FRAME_SIZE, Frame, FrameHeader, MAX_FRAME_SIZE_LIMIT, MAX_WINDOW_SIZE, Priority,
    decode_frame, encode_continuation, encode_data, encode_goaway, encode_headers, encode_ping,
    encode_priority, encode_push_promise, encode_rst_stream, encode_settings, encode_settings_ack,
    encode_window_update, parse_frame,
};

const MAX_ID: u32 = 0x7fff_ffff;

fn stream_id() -> impl Strategy<Value = u32> {
    1..=MAX_ID
}

fn priority() -> impl Strategy<Value = Priority> {
    (any::<bool>(), 0..=MAX_ID, any::<u8>()).prop_map(|(exclusive, dependency, weight)| Priority {
        exclusive,
        dependency,
        weight,
    })
}

/// Parses one complete frame from `buf` and asserts it consumed everything.
fn decode_exact(buf: &[u8]) -> Frame<'_> {
    let (f, used) = decode_frame(buf, MAX_FRAME_SIZE_LIMIT)
        .expect("valid frame")
        .expect("complete frame");
    assert_eq!(used, buf.len());
    f
}

proptest! {
    #[test]
    fn header_round_trip(length in 0..=MAX_FRAME_SIZE_LIMIT, frame_type in any::<u8>(), flags in any::<u8>(), sid in 0..=MAX_ID) {
        let h = FrameHeader { length, frame_type, flags, stream_id: sid };
        let mut v = Vec::new();
        h.encode(&mut v).unwrap();
        let arr: [u8; 9] = v.try_into().unwrap();
        prop_assert_eq!(FrameHeader::parse(&arr), h);
    }

    #[test]
    fn data_round_trip(sid in stream_id(), end in any::<bool>(), data in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let mut v = Vec::new();
        encode_data(&mut v, sid, end, &data).unwrap();
        prop_assert_eq!(decode_exact(&v), Frame::Data { stream_id: sid, end_stream: end, data: &data, flow_len: data.len() as u32 });
    }

    #[test]
    fn headers_round_trip(
        sid in stream_id(),
        end_stream in any::<bool>(),
        end_headers in any::<bool>(),
        prio in proptest::option::of(priority()),
        block in proptest::collection::vec(any::<u8>(), 0..1024),
    ) {
        prop_assume!(prio.is_none_or(|p| p.dependency != sid));
        let mut v = Vec::new();
        encode_headers(&mut v, sid, end_stream, end_headers, prio, &block).unwrap();
        prop_assert_eq!(
            decode_exact(&v),
            Frame::Headers { stream_id: sid, end_stream, end_headers, priority: prio, block: &block }
        );
    }

    #[test]
    fn priority_round_trip(sid in stream_id(), p in priority()) {
        prop_assume!(p.dependency != sid);
        let mut v = Vec::new();
        encode_priority(&mut v, sid, p).unwrap();
        prop_assert_eq!(decode_exact(&v), Frame::Priority { stream_id: sid, priority: p });
    }

    #[test]
    fn rst_round_trip(sid in stream_id(), code in any::<u32>()) {
        let mut v = Vec::new();
        encode_rst_stream(&mut v, sid, ErrorCode(code)).unwrap();
        prop_assert_eq!(decode_exact(&v), Frame::RstStream { stream_id: sid, code: ErrorCode(code) });
    }

    #[test]
    fn settings_round_trip(entries in proptest::collection::vec((0x100u16.., any::<u32>()), 0..10)) {
        // Unknown identifiers carry any value; they are never validated.
        let mut v = Vec::new();
        encode_settings(&mut v, &entries).unwrap();
        match decode_exact(&v) {
            Frame::Settings { ack: false, settings } => {
                prop_assert_eq!(settings.iter().collect::<Vec<_>>(), entries);
            }
            other => prop_assert!(false, "unexpected {other:?}"),
        }
    }

    #[test]
    fn valid_known_settings_round_trip(
        push in 0u32..=1,
        window in 0..=MAX_WINDOW_SIZE,
        frame in DEFAULT_MAX_FRAME_SIZE..=MAX_FRAME_SIZE_LIMIT,
    ) {
        let entries = [(0x2, push), (0x4, window), (0x5, frame)];
        let mut v = Vec::new();
        encode_settings(&mut v, &entries).unwrap();
        let f = decode_exact(&v);
        match f {
            Frame::Settings { settings, .. } => prop_assert_eq!(settings.iter().collect::<Vec<_>>(), entries.to_vec()),
            other => prop_assert!(false, "unexpected {other:?}"),
        }
    }

    #[test]
    fn push_promise_round_trip(sid in stream_id(), promised in stream_id(), end in any::<bool>(), block in proptest::collection::vec(any::<u8>(), 0..256)) {
        let mut v = Vec::new();
        encode_push_promise(&mut v, sid, end, promised, &block).unwrap();
        prop_assert_eq!(
            decode_exact(&v),
            Frame::PushPromise { stream_id: sid, end_headers: end, promised_id: promised, block: &block }
        );
    }

    #[test]
    fn ping_round_trip(ack in any::<bool>(), opaque in any::<[u8; 8]>()) {
        let mut v = Vec::new();
        encode_ping(&mut v, ack, opaque).unwrap();
        prop_assert_eq!(decode_exact(&v), Frame::Ping { ack, opaque });
    }

    #[test]
    fn goaway_round_trip(last in 0..=MAX_ID, code in any::<u32>(), debug in proptest::collection::vec(any::<u8>(), 0..128)) {
        let mut v = Vec::new();
        encode_goaway(&mut v, last, ErrorCode(code), &debug).unwrap();
        prop_assert_eq!(decode_exact(&v), Frame::GoAway { last_stream_id: last, code: ErrorCode(code), debug_data: &debug });
    }

    #[test]
    fn window_update_round_trip(sid in 0..=MAX_ID, inc in 1..=MAX_WINDOW_SIZE) {
        let mut v = Vec::new();
        encode_window_update(&mut v, sid, inc).unwrap();
        prop_assert_eq!(decode_exact(&v), Frame::WindowUpdate { stream_id: sid, increment: inc });
    }

    #[test]
    fn continuation_round_trip(sid in stream_id(), end in any::<bool>(), block in proptest::collection::vec(any::<u8>(), 0..512)) {
        let mut v = Vec::new();
        encode_continuation(&mut v, sid, end, &block).unwrap();
        prop_assert_eq!(decode_exact(&v), Frame::Continuation { stream_id: sid, end_headers: end, block: &block });
    }

    #[test]
    fn settings_ack_round_trip(_x in 0..1u8) {
        let mut v = Vec::new();
        encode_settings_ack(&mut v).unwrap();
        let is_ack = matches!(decode_exact(&v), Frame::Settings { ack: true, .. });
        prop_assert!(is_ack);
    }

    /// Arbitrary bytes, decoded frame after frame, never panic and never over-consume.
    #[test]
    fn arbitrary_bytes_never_panic(buf in proptest::collection::vec(any::<u8>(), 0..4096), max in prop_oneof![Just(DEFAULT_MAX_FRAME_SIZE), 16_384u32..=MAX_FRAME_SIZE_LIMIT]) {
        let mut rest: &[u8] = &buf;
        while !rest.is_empty() {
            match decode_frame(rest, max) {
                Ok(Some((_, used))) => {
                    prop_assert!(used >= 9 && used <= rest.len());
                    rest = &rest[used..];
                }
                Ok(None) | Err(_) => break,
            }
        }
    }

    /// Structured garbage: a valid header with a random payload, through parse_frame.
    #[test]
    fn arbitrary_payload_for_each_type_never_panics(
        ty in any::<u8>(),
        flags in any::<u8>(),
        sid in 0..=MAX_ID,
        payload in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let h = FrameHeader { length: payload.len() as u32, frame_type: ty, flags, stream_id: sid };
        let _ = parse_frame(h, &payload);
    }
}
