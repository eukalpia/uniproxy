//! The protobuf form, against bytes that were worked out by hand from the `.proto` files.

use uniproxy_trace::{Kind, Span, Value, otlp::export_request};

use crate::decoder::decode;

fn span() -> Span {
    Span {
        trace_id: [0x11; 16],
        span_id: [0x22; 8],
        parent: Some([0x33; 8]),
        remote_parent: true,
        flags: 1,
        trace_state: Some("a=1".to_owned()),
        name: "GET".to_owned(),
        kind: Kind::Server,
        start: 1,
        end: 0x0102_0304_0506_0708,
        attributes: vec![("k", Value::Str("v".to_owned())), ("n", Value::Int(300))],
        failed: true,
    }
}

#[rustfmt::skip]
const SPAN: &[u8] = &[
    // 1: trace_id, 2: span_id, 3: trace_state, 4: parent_span_id (wire type 2)
    0x0a, 16, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x12, 8, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
    0x1a, 3, b'a', b'=', b'1',
    0x22, 8, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
    // 5: name, 6: kind = SERVER
    0x2a, 3, b'G', b'E', b'T',
    0x30, 2,
    // 7, 8: fixed64, little endian
    0x39, 1, 0, 0, 0, 0, 0, 0, 0,
    0x41, 8, 7, 6, 5, 4, 3, 2, 1,
    // 9: KeyValue { 1: "k", 2: AnyValue { 1: "v" } }
    0x4a, 8, 0x0a, 1, b'k', 0x12, 3, 0x0a, 1, b'v',
    // 9: KeyValue { 1: "n", 2: AnyValue { 3: 300 } }
    0x4a, 8, 0x0a, 1, b'n', 0x12, 3, 0x18, 0xac, 0x02,
    // 15: Status { 3: ERROR }
    0x7a, 2, 0x18, 2,
    // 16: flags, fixed32: tag 16 << 3 | 5 = 133 takes two bytes
    0x85, 0x01, 0x01, 0x03, 0x00, 0x00,
];

#[test]
fn a_request_is_these_bytes() {
    let got = export_request(&[("s".to_owned(), "u".to_owned())], ("p", "1"), &[span()]);
    // ResourceSpans { 1: Resource { 1: KeyValue }, 2: ScopeSpans { 1: scope, 2: span } }
    let resource = [0x0a, 10, 0x0a, 8, 0x0a, 1, b's', 0x12, 3, 0x0a, 1, b'u'];
    // The lengths are all below 128, a byte each: the span is 98 bytes, so ScopeSpans is 108 and
    // ResourceSpans 12 + 2 + 108.
    assert_eq!(SPAN.len(), 98);
    let mut want = vec![0x0a, 122];
    want.extend(resource);
    want.extend([0x12, 108, 0x0a, 6, 0x0a, 1, b'p', 0x12, 1, b'1', 0x12, 98]);
    want.extend_from_slice(SPAN);
    assert_eq!(got, want);
}

#[test]
fn the_decoder_reads_what_is_written() {
    let many: Vec<Span> = (0..200).map(|i| Span { span_id: [i; 8], parent: None, remote_parent: false, trace_state: None, failed: false, ..span() }).collect();
    let got = decode(&export_request(&[("service.name".to_owned(), "x".to_owned())], ("uniproxy", "0"), &many));
    assert_eq!(got.len(), 200);
    assert_eq!(got[7].span_id, [7; 8]);
    assert_eq!((got[7].parent.len(), got[7].status, got[7].flags, got[7].kind), (0, 0, 0x101, 2));
    assert_eq!(got[7].resource, [("service.name".to_owned(), "x".to_owned())]);
    assert_eq!(got[7].scope, "uniproxy");
    assert_eq!(got[7].get("n"), Some("300"));
}

#[test]
fn a_negative_number_takes_ten_bytes() {
    let s = Span { attributes: vec![("n", Value::Int(-1))], ..span() };
    assert_eq!(decode(&export_request(&[], ("p", "1"), &[s]))[0].get("n"), Some("-1"));
}
