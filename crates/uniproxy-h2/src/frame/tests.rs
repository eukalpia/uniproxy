use super::*;
use crate::error::{ErrorCode as C, ErrorKind};
use frame_type as t;

fn hdr(ty: u8, flags: u8, sid: u32, len: usize) -> FrameHeader {
    FrameHeader {
        length: len as u32,
        frame_type: ty,
        flags,
        stream_id: sid,
    }
}

/// Parses an isolated frame whose payload is `payload`.
fn p(ty: u8, flags: u8, sid: u32, payload: &[u8]) -> Result<Frame<'_>, H2Error> {
    parse_frame(hdr(ty, flags, sid, payload.len()), payload)
}

/// Builds the full wire bytes of a frame, header included.
fn wire(ty: u8, flags: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    hdr(ty, flags, sid, payload.len()).encode(&mut v).unwrap();
    v.extend_from_slice(payload);
    v
}

fn conn(code: C) -> H2Error {
    H2Error::connection(code)
}

fn strm(id: u32, code: C) -> H2Error {
    H2Error::stream(id, code)
}

// ---- header ---------------------------------------------------------------

#[test]
fn header_parse_reads_all_fields_and_masks_reserved_bit() {
    let buf = [0x00, 0x01, 0x02, 0x01, 0x25, 0x80, 0x00, 0x00, 0x03];
    let h = FrameHeader::parse(&buf);
    assert_eq!(
        h,
        FrameHeader {
            length: 0x0102,
            frame_type: 1,
            flags: 0x25,
            stream_id: 3
        }
    );
}

#[test]
fn header_parse_max_length_and_stream_id() {
    let buf = [0xff, 0xff, 0xff, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff];
    let h = FrameHeader::parse(&buf);
    assert_eq!(h.length, MAX_FRAME_SIZE_LIMIT);
    assert_eq!(h.stream_id, 0x7fff_ffff);
}

#[test]
fn header_encode_round_trips() {
    let h = FrameHeader {
        length: 0xabcdef,
        frame_type: 9,
        flags: 0x04,
        stream_id: 0x1234_5678,
    };
    let mut v = Vec::new();
    h.encode(&mut v).unwrap();
    assert_eq!(v.len(), FRAME_HEADER_LEN);
    let arr: [u8; 9] = v.try_into().unwrap();
    assert_eq!(FrameHeader::parse(&arr), h);
}

#[test]
fn header_encode_rejects_length_over_24_bits() {
    let h = FrameHeader {
        length: 1 << 24,
        frame_type: 0,
        flags: 0,
        stream_id: 1,
    };
    assert_eq!(h.encode(&mut Vec::new()), Err(EncodeError::PayloadTooLarge));
}

#[test]
fn header_encode_rejects_stream_id_with_reserved_bit() {
    let h = FrameHeader {
        length: 0,
        frame_type: 0,
        flags: 0,
        stream_id: 0x8000_0000,
    };
    assert_eq!(h.encode(&mut Vec::new()), Err(EncodeError::InvalidStreamId));
}

// ---- decode_frame: buffering and size limit ---------------------------------

#[test]
fn decode_needs_more_bytes_until_header_and_payload_arrive() {
    let full = wire(t::PING, 0, 0, &[1; 8]);
    assert_eq!(decode_frame(&full[..5], DEFAULT_MAX_FRAME_SIZE), Ok(None));
    assert_eq!(decode_frame(&full[..12], DEFAULT_MAX_FRAME_SIZE), Ok(None));
    assert!(
        decode_frame(&full, DEFAULT_MAX_FRAME_SIZE)
            .unwrap()
            .is_some()
    );
}

#[test]
fn decode_consumes_exactly_one_frame() {
    let mut buf = wire(t::PING, 0, 0, &[7; 8]);
    let first_len = buf.len();
    buf.extend(wire(t::PING, flags::ACK, 0, &[8; 8]));
    let (f, used) = decode_frame(&buf, DEFAULT_MAX_FRAME_SIZE).unwrap().unwrap();
    assert_eq!(used, first_len);
    assert_eq!(
        f,
        Frame::Ping {
            ack: false,
            opaque: [7; 8]
        }
    );
}

#[test]
fn decode_rejects_oversized_frame_before_payload_is_buffered() {
    // Only the header has arrived; the declared length is above the limit.
    let mut buf = vec![0, 0x40, 0x01, t::DATA, 0, 0, 0, 0, 1];
    assert_eq!(
        decode_frame(&buf, DEFAULT_MAX_FRAME_SIZE),
        Err(strm(1, C::FRAME_SIZE_ERROR))
    );
    buf[3] = t::HEADERS;
    buf[8] = 0x03; // stream 3 is still a stream error for DATA, but HEADERS is connection-scoped
    assert_eq!(
        decode_frame(&buf, DEFAULT_MAX_FRAME_SIZE),
        Err(conn(C::FRAME_SIZE_ERROR))
    );
}

#[test]
fn decode_oversize_scope_follows_section_4_2() {
    let big = DEFAULT_MAX_FRAME_SIZE + 1;
    let cases = [
        (t::DATA, 1, strm(1, C::FRAME_SIZE_ERROR)),
        (t::DATA, 0, conn(C::FRAME_SIZE_ERROR)),
        (t::HEADERS, 1, conn(C::FRAME_SIZE_ERROR)),
        (t::CONTINUATION, 1, conn(C::FRAME_SIZE_ERROR)),
        (t::SETTINGS, 0, conn(C::FRAME_SIZE_ERROR)),
        (t::PRIORITY, 1, strm(1, C::FRAME_SIZE_ERROR)),
        (t::RST_STREAM, 1, conn(C::FRAME_SIZE_ERROR)),
        (t::PING, 0, conn(C::FRAME_SIZE_ERROR)),
        (t::WINDOW_UPDATE, 1, conn(C::FRAME_SIZE_ERROR)),
        (0xfa, 1, strm(1, C::FRAME_SIZE_ERROR)),
    ];
    for (ty, sid, want) in cases {
        let mut buf = vec![0, 0, 0, ty, 0, 0, 0, 0, sid as u8];
        buf[0] = (big >> 16) as u8;
        buf[1] = (big >> 8) as u8;
        buf[2] = big as u8;
        assert_eq!(
            decode_frame(&buf, DEFAULT_MAX_FRAME_SIZE),
            Err(want),
            "type {ty:#x} stream {sid}"
        );
    }
}

#[test]
fn decode_honours_negotiated_max_frame_size() {
    let payload = vec![0u8; 20_000];
    let w = wire(t::DATA, 0, 1, &payload);
    assert_eq!(
        decode_frame(&w, DEFAULT_MAX_FRAME_SIZE),
        Err(strm(1, C::FRAME_SIZE_ERROR))
    );
    assert!(decode_frame(&w, 32_768).unwrap().is_some());
}

// ---- DATA -------------------------------------------------------------------

#[test]
fn data_plain_and_end_stream() {
    assert_eq!(
        p(t::DATA, flags::END_STREAM, 5, b"abc"),
        Ok(Frame::Data {
            stream_id: 5,
            end_stream: true,
            data: b"abc",
            flow_len: 3,
        })
    );
}

#[test]
fn data_padding_is_removed() {
    // pad length 2, data "abc", two padding octets
    let payload = [2, b'a', b'b', b'c', 0, 0];
    assert_eq!(
        p(t::DATA, flags::PADDED, 1, &payload),
        Ok(Frame::Data {
            stream_id: 1,
            end_stream: false,
            data: b"abc",
            flow_len: 6,
        })
    );
}

#[test]
fn data_padding_may_fill_all_but_the_pad_length_octet() {
    let payload = [4, 0, 0, 0, 0];
    assert_eq!(
        p(t::DATA, flags::PADDED, 1, &payload),
        Ok(Frame::Data {
            stream_id: 1,
            end_stream: false,
            data: b"",
            flow_len: 5,
        })
    );
}

#[test]
fn data_padding_equal_to_payload_length_is_protocol_error() {
    let payload = [3, 0, 0];
    assert_eq!(
        p(t::DATA, flags::PADDED, 1, &payload),
        Err(conn(C::PROTOCOL_ERROR))
    );
}

#[test]
fn data_padded_with_empty_payload_is_frame_size_error() {
    assert_eq!(
        p(t::DATA, flags::PADDED, 1, &[]),
        Err(strm(1, C::FRAME_SIZE_ERROR))
    );
}

#[test]
fn data_on_stream_zero_is_protocol_error() {
    assert_eq!(p(t::DATA, 0, 0, b"x"), Err(conn(C::PROTOCOL_ERROR)));
}

// ---- HEADERS ----------------------------------------------------------------

#[test]
fn headers_plain_with_flags() {
    let f = p(
        t::HEADERS,
        flags::END_HEADERS | flags::END_STREAM,
        1,
        b"blk",
    )
    .unwrap();
    assert_eq!(
        f,
        Frame::Headers {
            stream_id: 1,
            end_stream: true,
            end_headers: true,
            priority: None,
            block: b"blk"
        }
    );
}

#[test]
fn headers_padding_is_removed() {
    let payload = [1, b'h', b'b', 0];
    let f = p(t::HEADERS, flags::PADDED | flags::END_HEADERS, 3, &payload).unwrap();
    assert_eq!(
        f,
        Frame::Headers {
            stream_id: 3,
            end_stream: false,
            end_headers: true,
            priority: None,
            block: b"hb"
        }
    );
}

#[test]
fn headers_priority_fields_are_parsed() {
    // exclusive, dependency 7, weight 200
    let payload = [0x80, 0, 0, 7, 200, b'h'];
    let f = p(
        t::HEADERS,
        flags::PRIORITY | flags::END_HEADERS,
        3,
        &payload,
    )
    .unwrap();
    assert_eq!(
        f,
        Frame::Headers {
            stream_id: 3,
            end_stream: false,
            end_headers: true,
            priority: Some(Priority {
                exclusive: true,
                dependency: 7,
                weight: 200
            }),
            block: b"h",
        }
    );
}

#[test]
fn headers_priority_with_padding_reads_after_pad_length() {
    let payload = [1, 0, 0, 0, 5, 9, b'h', 0];
    let f = p(
        t::HEADERS,
        flags::PADDED | flags::PRIORITY | flags::END_HEADERS,
        3,
        &payload,
    )
    .unwrap();
    assert_eq!(
        f,
        Frame::Headers {
            stream_id: 3,
            end_stream: false,
            end_headers: true,
            priority: Some(Priority {
                exclusive: false,
                dependency: 5,
                weight: 9
            }),
            block: b"h",
        }
    );
}

#[test]
fn headers_priority_flag_with_short_payload_is_connection_frame_size_error() {
    assert_eq!(
        p(t::HEADERS, flags::PRIORITY, 3, &[0, 0, 0, 1]),
        Err(conn(C::FRAME_SIZE_ERROR))
    );
}

#[test]
fn headers_padding_too_large_is_connection_protocol_error() {
    assert_eq!(
        p(t::HEADERS, flags::PADDED, 1, &[5, 0, 0]),
        Err(conn(C::PROTOCOL_ERROR))
    );
}

#[test]
fn headers_padded_with_empty_payload_is_connection_frame_size_error() {
    assert_eq!(
        p(t::HEADERS, flags::PADDED, 1, &[]),
        Err(conn(C::FRAME_SIZE_ERROR))
    );
}

#[test]
fn headers_depending_on_itself_is_connection_protocol_error() {
    let payload = [0, 0, 0, 3, 0, b'h'];
    assert_eq!(
        p(
            t::HEADERS,
            flags::PRIORITY | flags::END_HEADERS,
            3,
            &payload
        ),
        Err(conn(C::PROTOCOL_ERROR))
    );
}

#[test]
fn headers_on_stream_zero_is_connection_protocol_error() {
    assert_eq!(
        p(t::HEADERS, flags::END_HEADERS, 0, b"h"),
        Err(conn(C::PROTOCOL_ERROR))
    );
}

// ---- PRIORITY ---------------------------------------------------------------

#[test]
fn priority_parses_five_octets() {
    assert_eq!(
        p(t::PRIORITY, 0, 5, &[0x00, 0, 0, 0x09, 15]),
        Ok(Frame::Priority {
            stream_id: 5,
            priority: Priority {
                exclusive: false,
                dependency: 9,
                weight: 15
            }
        })
    );
}

#[test]
fn priority_wrong_length_is_stream_frame_size_error() {
    assert_eq!(
        p(t::PRIORITY, 0, 5, &[0, 0, 0, 0]),
        Err(strm(5, C::FRAME_SIZE_ERROR))
    );
    assert_eq!(
        p(t::PRIORITY, 0, 5, &[0; 6]),
        Err(strm(5, C::FRAME_SIZE_ERROR))
    );
}

#[test]
fn priority_on_stream_zero_is_connection_protocol_error() {
    assert_eq!(p(t::PRIORITY, 0, 0, &[0; 5]), Err(conn(C::PROTOCOL_ERROR)));
}

#[test]
fn priority_depending_on_itself_is_stream_protocol_error() {
    assert_eq!(
        p(t::PRIORITY, 0, 5, &[0, 0, 0, 5, 1]),
        Err(strm(5, C::PROTOCOL_ERROR))
    );
}

// ---- RST_STREAM -------------------------------------------------------------

#[test]
fn rst_stream_parses_code() {
    assert_eq!(
        p(t::RST_STREAM, 0, 3, &[0, 0, 0, 8]),
        Ok(Frame::RstStream {
            stream_id: 3,
            code: C::CANCEL
        })
    );
}

#[test]
fn rst_stream_wrong_length_is_connection_frame_size_error() {
    assert_eq!(
        p(t::RST_STREAM, 0, 3, &[0, 0, 0]),
        Err(conn(C::FRAME_SIZE_ERROR))
    );
    assert_eq!(
        p(t::RST_STREAM, 0, 3, &[0; 5]),
        Err(conn(C::FRAME_SIZE_ERROR))
    );
}

#[test]
fn rst_stream_on_stream_zero_is_connection_protocol_error() {
    assert_eq!(
        p(t::RST_STREAM, 0, 0, &[0; 4]),
        Err(conn(C::PROTOCOL_ERROR))
    );
}

// ---- SETTINGS ---------------------------------------------------------------

fn settings_payload(pairs: &[(u16, u32)]) -> Vec<u8> {
    pairs
        .iter()
        .flat_map(|(id, v)| id.to_be_bytes().into_iter().chain(v.to_be_bytes()))
        .collect()
}

fn settings(pairs: &[(u16, u32)]) -> Result<Frame<'static>, H2Error> {
    let bytes: &'static [u8] = Box::leak(settings_payload(pairs).into_boxed_slice());
    p(t::SETTINGS, 0, 0, bytes)
}

#[test]
fn settings_empty_frame_is_valid() {
    assert!(matches!(
        p(t::SETTINGS, 0, 0, &[]),
        Ok(Frame::Settings { ack: false, .. })
    ));
}

#[test]
fn settings_ack_must_be_empty() {
    assert_eq!(
        p(t::SETTINGS, flags::ACK, 0, &[]),
        Ok(Frame::Settings {
            ack: true,
            settings: Settings { payload: &[] }
        })
    );
    assert_eq!(
        p(t::SETTINGS, flags::ACK, 0, &[0; 6]),
        Err(conn(C::FRAME_SIZE_ERROR))
    );
}

#[test]
fn settings_on_nonzero_stream_is_connection_protocol_error() {
    assert_eq!(p(t::SETTINGS, 0, 1, &[]), Err(conn(C::PROTOCOL_ERROR)));
}

#[test]
fn settings_length_not_multiple_of_six_is_frame_size_error() {
    assert_eq!(
        p(t::SETTINGS, 0, 0, &[0; 7]),
        Err(conn(C::FRAME_SIZE_ERROR))
    );
}

#[test]
fn settings_enable_push_only_zero_or_one() {
    assert!(settings(&[(setting_id::ENABLE_PUSH, 0)]).is_ok());
    assert!(settings(&[(setting_id::ENABLE_PUSH, 1)]).is_ok());
    assert_eq!(
        settings(&[(setting_id::ENABLE_PUSH, 2)]),
        Err(conn(C::PROTOCOL_ERROR))
    );
}

#[test]
fn settings_initial_window_size_limit() {
    assert!(settings(&[(setting_id::INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE)]).is_ok());
    assert_eq!(
        settings(&[(setting_id::INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE + 1)]),
        Err(conn(C::FLOW_CONTROL_ERROR))
    );
}

#[test]
fn settings_max_frame_size_range() {
    assert_eq!(
        settings(&[(setting_id::MAX_FRAME_SIZE, 16_383)]),
        Err(conn(C::PROTOCOL_ERROR))
    );
    assert!(settings(&[(setting_id::MAX_FRAME_SIZE, 16_384)]).is_ok());
    assert!(settings(&[(setting_id::MAX_FRAME_SIZE, MAX_FRAME_SIZE_LIMIT)]).is_ok());
    assert_eq!(
        settings(&[(setting_id::MAX_FRAME_SIZE, MAX_FRAME_SIZE_LIMIT + 1)]),
        Err(conn(C::PROTOCOL_ERROR))
    );
}

#[test]
fn settings_enable_connect_protocol_only_zero_or_one() {
    assert!(settings(&[(setting_id::ENABLE_CONNECT_PROTOCOL, 1)]).is_ok());
    assert_eq!(
        settings(&[(setting_id::ENABLE_CONNECT_PROTOCOL, 2)]),
        Err(conn(C::PROTOCOL_ERROR))
    );
}

#[test]
fn settings_unknown_ids_are_kept_by_iterator_but_not_validated() {
    let f = settings(&[
        (0xabcd, 0xffff_ffff),
        (setting_id::MAX_CONCURRENT_STREAMS, 100),
    ])
    .unwrap();
    let Frame::Settings { settings, .. } = f else {
        panic!("not settings")
    };
    let got: Vec<_> = settings.iter().collect();
    assert_eq!(got, vec![(0xabcd, 0xffff_ffff), (3, 100)]);
}

// ---- PUSH_PROMISE -----------------------------------------------------------

#[test]
fn push_promise_is_parsed_for_rejection() {
    let mut payload = vec![0, 0, 0, 2];
    payload.extend_from_slice(b"hb");
    assert_eq!(
        p(t::PUSH_PROMISE, flags::END_HEADERS, 1, &payload),
        Ok(Frame::PushPromise {
            stream_id: 1,
            end_headers: true,
            promised_id: 2,
            block: b"hb"
        })
    );
}

#[test]
fn push_promise_padding_and_promised_id_are_checked() {
    let payload = [1, 0, 0, 0, 2, b'h', 0];
    assert_eq!(
        p(t::PUSH_PROMISE, flags::PADDED, 1, &payload),
        Ok(Frame::PushPromise {
            stream_id: 1,
            end_headers: false,
            promised_id: 2,
            block: b"h"
        })
    );
    assert_eq!(
        p(t::PUSH_PROMISE, 0, 1, &[0, 0, 0, 0]),
        Err(conn(C::PROTOCOL_ERROR))
    );
    assert_eq!(
        p(t::PUSH_PROMISE, 0, 1, &[0, 0, 0]),
        Err(conn(C::FRAME_SIZE_ERROR))
    );
    assert_eq!(
        p(t::PUSH_PROMISE, 0, 0, &[0, 0, 0, 2]),
        Err(conn(C::PROTOCOL_ERROR))
    );
}

// ---- PING -------------------------------------------------------------------

#[test]
fn ping_parses_opaque_data() {
    let data = [1, 2, 3, 4, 5, 6, 7, 8];
    assert_eq!(
        p(t::PING, flags::ACK, 0, &data),
        Ok(Frame::Ping {
            ack: true,
            opaque: data
        })
    );
}

#[test]
fn ping_wrong_length_is_connection_frame_size_error() {
    assert_eq!(p(t::PING, 0, 0, &[0; 7]), Err(conn(C::FRAME_SIZE_ERROR)));
    assert_eq!(p(t::PING, 0, 0, &[0; 9]), Err(conn(C::FRAME_SIZE_ERROR)));
}

#[test]
fn ping_on_nonzero_stream_is_connection_protocol_error() {
    assert_eq!(p(t::PING, 0, 1, &[0; 8]), Err(conn(C::PROTOCOL_ERROR)));
}

// ---- GOAWAY -----------------------------------------------------------------

#[test]
fn goaway_parses_last_stream_code_and_debug_data() {
    let mut payload = vec![0x80, 0, 0, 7, 0, 0, 0, 0xb];
    payload.extend_from_slice(b"bye");
    assert_eq!(
        p(t::GOAWAY, 0, 0, &payload),
        Ok(Frame::GoAway {
            last_stream_id: 7,
            code: C::ENHANCE_YOUR_CALM,
            debug_data: b"bye"
        })
    );
}

#[test]
fn goaway_minimum_length_and_stream_zero() {
    assert!(p(t::GOAWAY, 0, 0, &[0; 8]).is_ok());
    assert_eq!(p(t::GOAWAY, 0, 0, &[0; 7]), Err(conn(C::FRAME_SIZE_ERROR)));
    assert_eq!(p(t::GOAWAY, 0, 1, &[0; 8]), Err(conn(C::PROTOCOL_ERROR)));
}

// ---- WINDOW_UPDATE ----------------------------------------------------------

#[test]
fn window_update_parses_increment_and_masks_reserved_bit() {
    assert_eq!(
        p(t::WINDOW_UPDATE, 0, 0, &[0x80, 0, 0, 1]),
        Ok(Frame::WindowUpdate {
            stream_id: 0,
            increment: 1
        })
    );
    assert_eq!(
        p(t::WINDOW_UPDATE, 0, 3, &[0x7f, 0xff, 0xff, 0xff]),
        Ok(Frame::WindowUpdate {
            stream_id: 3,
            increment: MAX_WINDOW_SIZE
        })
    );
}

#[test]
fn window_update_zero_increment_depends_on_scope() {
    assert_eq!(
        p(t::WINDOW_UPDATE, 0, 0, &[0, 0, 0, 0]),
        Err(conn(C::PROTOCOL_ERROR))
    );
    assert_eq!(
        p(t::WINDOW_UPDATE, 0, 3, &[0, 0, 0, 0]),
        Err(strm(3, C::PROTOCOL_ERROR))
    );
}

#[test]
fn window_update_wrong_length_is_connection_frame_size_error() {
    assert_eq!(
        p(t::WINDOW_UPDATE, 0, 3, &[0, 0, 1]),
        Err(conn(C::FRAME_SIZE_ERROR))
    );
    assert_eq!(
        p(t::WINDOW_UPDATE, 0, 3, &[0, 0, 0, 1, 0]),
        Err(conn(C::FRAME_SIZE_ERROR))
    );
}

// ---- CONTINUATION and unknown types ----------------------------------------

#[test]
fn continuation_parses_block_and_end_headers() {
    assert_eq!(
        p(t::CONTINUATION, flags::END_HEADERS, 3, b"xy"),
        Ok(Frame::Continuation {
            stream_id: 3,
            end_headers: true,
            block: b"xy"
        })
    );
}

#[test]
fn continuation_on_stream_zero_is_connection_protocol_error() {
    assert_eq!(p(t::CONTINUATION, 0, 0, b"x"), Err(conn(C::PROTOCOL_ERROR)));
}

#[test]
fn unknown_frame_types_are_returned_not_rejected() {
    assert_eq!(
        p(0xfa, 0x55, 0, b"anything"),
        Ok(Frame::Unknown {
            frame_type: 0xfa,
            flags: 0x55,
            stream_id: 0
        })
    );
    assert_eq!(
        p(0xfa, 0x55, 9, b""),
        Ok(Frame::Unknown {
            frame_type: 0xfa,
            flags: 0x55,
            stream_id: 9
        })
    );
}

// ---- encoders: exact bytes --------------------------------------------------

#[test]
fn encoders_produce_expected_bytes() {
    let mut v = Vec::new();
    encode_settings_ack(&mut v).unwrap();
    assert_eq!(v, [0, 0, 0, 4, 1, 0, 0, 0, 0]);

    let mut v = Vec::new();
    encode_ping(&mut v, true, [9; 8]).unwrap();
    assert_eq!(v, [0, 0, 8, 6, 1, 0, 0, 0, 0, 9, 9, 9, 9, 9, 9, 9, 9]);

    let mut v = Vec::new();
    encode_window_update(&mut v, 5, 1000).unwrap();
    assert_eq!(v, [0, 0, 4, 8, 0, 0, 0, 0, 5, 0, 0, 3, 232]);

    let mut v = Vec::new();
    encode_rst_stream(&mut v, 1, C::CANCEL).unwrap();
    assert_eq!(v, [0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 8]);

    let mut v = Vec::new();
    encode_goaway(&mut v, 3, C::NO_ERROR, b"x").unwrap();
    assert_eq!(v, [0, 0, 9, 7, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, b'x']);
}

#[test]
fn encoders_validate_arguments() {
    assert_eq!(
        encode_window_update(&mut Vec::new(), 1, 0),
        Err(EncodeError::InvalidWindowIncrement)
    );
    assert_eq!(
        encode_window_update(&mut Vec::new(), 1, MAX_WINDOW_SIZE + 1),
        Err(EncodeError::InvalidWindowIncrement)
    );
    assert_eq!(
        encode_data(&mut Vec::new(), 0x8000_0000, false, b""),
        Err(EncodeError::InvalidStreamId)
    );
    let huge = vec![0u8; 1 << 24];
    assert_eq!(
        encode_data(&mut Vec::new(), 1, false, &huge),
        Err(EncodeError::PayloadTooLarge)
    );
}

#[test]
fn encoders_append_without_clearing_and_reuse_capacity() {
    let mut v = Vec::with_capacity(64);
    v.push(0xff);
    encode_ping(&mut v, false, [0; 8]).unwrap();
    assert_eq!(v[0], 0xff);
    assert_eq!(v.len(), 1 + FRAME_HEADER_LEN + 8);
    assert_eq!(v.capacity(), 64);
}

#[test]
fn encode_then_parse_priority_and_headers_round_trip() {
    let pr = Priority {
        exclusive: true,
        dependency: 0x7fff_fffe,
        weight: 255,
    };
    let mut v = Vec::new();
    encode_headers(&mut v, 7, true, true, Some(pr), b"block").unwrap();
    let (f, used) = decode_frame(&v, DEFAULT_MAX_FRAME_SIZE).unwrap().unwrap();
    assert_eq!(used, v.len());
    assert_eq!(
        f,
        Frame::Headers {
            stream_id: 7,
            end_stream: true,
            end_headers: true,
            priority: Some(pr),
            block: b"block"
        }
    );
}

#[test]
fn error_kind_is_connection_scoped_for_connection_helper() {
    assert_eq!(conn(C::NO_ERROR).kind, ErrorKind::Connection);
}
