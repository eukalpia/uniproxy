//! Raw wire builders written from SPOE.txt, deliberately independent of the crate's own
//! encoders, so that a test checks the crate against the specification rather than against
//! itself.
#![allow(dead_code)]

/// FIN flag (bit 0 of the 4-byte flags field).
pub const FIN: u32 = 0x1;

/// Length prefix plus frame body. `sid` and `fid` must be below 240 (one varint byte).
pub fn frame(kind: u8, flags: u32, sid: u8, fid: u8, payload: &[u8]) -> Vec<u8> {
    let mut body = vec![kind];
    body.extend_from_slice(&flags.to_be_bytes());
    body.push(sid);
    body.push(fid);
    body.extend_from_slice(payload);
    let mut out = (body.len() as u32).to_be_bytes().to_vec();
    out.extend(body);
    out
}

/// SPOP string: one length byte (the text must be shorter than 240 bytes) then the bytes.
pub fn string(text: &str) -> Vec<u8> {
    assert!(text.len() < 240);
    let mut v = vec![text.len() as u8];
    v.extend_from_slice(text.as_bytes());
    v
}

/// KV item with a STRING value (type 8).
pub fn kv_str(key: &str, value: &str) -> Vec<u8> {
    let mut v = string(key);
    v.push(0x08);
    v.extend(string(value));
    v
}

/// KV item with a UINT32 value (type 3) whose varint is one byte (value below 240).
pub fn kv_u32_small(key: &str, value: u8) -> Vec<u8> {
    assert!(value < 240);
    let mut v = string(key);
    v.extend([0x03, value]);
    v
}

/// KV item with a UINT32 value (type 3) and an explicit varint encoding.
pub fn kv_u32_raw(key: &str, varint: &[u8]) -> Vec<u8> {
    let mut v = string(key);
    v.push(0x03);
    v.extend_from_slice(varint);
    v
}

/// varint of 16384, from SPOE.txt's peers encoding: 0xF0 | 0, then (16384 - 240) >> 4 = 1009
/// is written as 0xF1 (1009 - 128 with the flag bit), then 6.
pub const VARINT_16384: [u8; 3] = [0xF0, 0xF1, 0x06];

/// AGENT-HELLO payload with version, max-frame-size (raw varint) and capabilities.
pub fn agent_hello_payload(version: &str, max_varint: &[u8], caps: &str) -> Vec<u8> {
    let mut p = kv_str("version", version);
    p.extend(kv_u32_raw("max-frame-size", max_varint));
    p.extend(kv_str("capabilities", caps));
    p
}

/// A complete AGENT-HELLO frame on stream 0, frame 0.
pub fn agent_hello_frame(version: &str, max_varint: &[u8], caps: &str) -> Vec<u8> {
    frame(
        101,
        FIN,
        0,
        0,
        &agent_hello_payload(version, max_varint, caps),
    )
}

/// A complete AGENT-DISCONNECT frame on stream 0, frame 0, with a UINT32 status code (small)
/// and a STRING message.
pub fn agent_disconnect_frame(status: u8, message: &str) -> Vec<u8> {
    let mut p = kv_u32_small("status-code", status);
    p.extend(kv_str("message", message));
    frame(102, FIN, 0, 0, &p)
}

/// The HAPROXY-HELLO bytes of the documented example in `docs/learn/26-spoe.md`:
/// supported-versions "2.0", max-frame-size 16384, capabilities "pipelining".
pub const HAPROXY_HELLO_EXAMPLE: &[u8] = &[
    // length prefix: frame body is 75 (0x4B) bytes
    0x00, 0x00, 0x00, 0x4B,
    // type 1 (HAPROXY-HELLO), flags 0x00000001 (FIN), stream-id 0, frame-id 0
    0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
    // "supported-versions" (18 bytes), STRING "2.0"
    0x12, b's', b'u', b'p', b'p', b'o', b'r', b't', b'e', b'd', b'-', b'v', b'e', b'r', b's', b'i',
    b'o', b'n', b's', 0x08, 0x03, b'2', b'.', b'0',
    // "max-frame-size" (14 bytes), UINT32 16384 as varint F0 F1 06
    0x0E, b'm', b'a', b'x', b'-', b'f', b'r', b'a', b'm', b'e', b'-', b's', b'i', b'z', b'e', 0x03,
    0xF0, 0xF1, 0x06, // "capabilities" (12 bytes), STRING "pipelining" (10 bytes)
    0x0C, b'c', b'a', b'p', b'a', b'b', b'i', b'l', b'i', b't', b'i', b'e', b's', 0x08, 0x0A, b'p',
    b'i', b'p', b'e', b'l', b'i', b'n', b'i', b'n', b'g',
];

/// The NOTIFY bytes of the documented example: stream 1, frame 1, message
/// `get-ip-reputation` with one argument `ip` = IPv4 192.0.2.1.
pub const NOTIFY_EXAMPLE: &[u8] = &[
    // length prefix: frame body is 34 (0x22) bytes
    0x00, 0x00, 0x00, 0x22, // type 3 (NOTIFY), flags FIN, stream-id 1, frame-id 1
    0x03, 0x00, 0x00, 0x00, 0x01, 0x01, 0x01,
    // message name "get-ip-reputation" (17 bytes), NB-ARGS 1
    0x11, b'g', b'e', b't', b'-', b'i', b'p', b'-', b'r', b'e', b'p', b'u', b't', b'a', b't', b'i',
    b'o', b'n', 0x01, // arg name "ip" (2 bytes), IPV4 192.0.2.1 (type 6)
    0x02, b'i', b'p', 0x06, 0xC0, 0x00, 0x02, 0x01,
];

/// The ACK bytes of the documented example: stream 1, frame 1, one SET-VAR action
/// (scope txn, name "score", UINT32 42).
pub const ACK_EXAMPLE: &[u8] = &[
    // length prefix: frame body is 18 (0x12) bytes
    0x00, 0x00, 0x00, 0x12, // type 103 (ACK), flags FIN, stream-id 1, frame-id 1
    0x67, 0x00, 0x00, 0x00, 0x01, 0x01, 0x01,
    // ACTION SET-VAR (1), NB-ARGS 3, VAR-SCOPE txn (2)
    0x01, 0x03, 0x02, // VAR-NAME "score" (5 bytes), UINT32 42 (0x2A)
    0x05, b's', b'c', b'o', b'r', b'e', 0x03, 0x2A,
];
