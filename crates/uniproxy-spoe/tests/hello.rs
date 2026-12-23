//! Version negotiation rules of SPOE.txt 3.2.4 / 3.2.5, mirrored from HAProxy 3.x
//! (`spop_supported_versions` in `mux_spop.c`: only 2.0 is supported) and the status
//! codes of 3.5.

use crate::common;

use common::{VARINT_16384, agent_hello_payload, kv_str, kv_u32_raw, kv_u32_small, string};
use uniproxy_spoe::{
    AgentHello, Error, SUPPORTED_VERSIONS, StatusCode, Version, decode_agent_hello,
};

fn decode(payload: &[u8]) -> Result<AgentHello, Error> {
    decode_agent_hello(payload, 16384)
}

fn status_of(r: Result<AgentHello, Error>) -> StatusCode {
    match r {
        Err(e) => e.status(),
        Ok(h) => panic!("expected an error, got {h:?}"),
    }
}

#[test]
fn version_parses_major_dot_minor_with_surrounding_spaces() {
    assert_eq!(Version::parse(b"2.0"), Some(Version::new(2, 0)));
    assert_eq!(Version::parse(b" 2.0 "), Some(Version::new(2, 0)));
    assert_eq!(Version::parse(b"2.10"), Some(Version::new(2, 10)));
    assert_eq!(Version::parse(b"02.0"), Some(Version::new(2, 0)));
    assert_eq!(Version::parse(b"2.999"), Some(Version::new(2, 999)));
}

#[test]
fn version_rejects_malformed_strings() {
    for bad in [
        &b""[..],
        b"2",
        b"2.",
        b".0",
        b"0.5",
        b"2.1000",
        b"2.0.1",
        b"two.zero",
        b"2 .0",
        b"2.0x",
        b"-2.0",
    ] {
        assert_eq!(
            Version::parse(bad),
            None,
            "{:?}",
            String::from_utf8_lossy(bad)
        );
    }
}

#[test]
fn only_2_0_is_supported_as_in_haproxy_3() {
    assert_eq!(
        SUPPORTED_VERSIONS,
        &[(Version::new(2, 0), Version::new(2, 0))]
    );
}

#[test]
fn agent_hello_2_0_with_pipelining_is_accepted() {
    let payload = agent_hello_payload("2.0", &VARINT_16384, "pipelining");
    let hello = decode(&payload).unwrap();
    assert_eq!(hello.version, Version::new(2, 0));
    assert_eq!(hello.max_frame_size, 16384);
    assert_eq!(hello.capabilities, vec!["pipelining".to_string()]);
}

#[test]
fn capabilities_are_comma_separated_and_spaces_are_ignored() {
    let payload = agent_hello_payload("2.0", &VARINT_16384, " pipelining , other ,");
    let hello = decode(&payload).unwrap();
    assert_eq!(
        hello.capabilities,
        vec!["pipelining".to_string(), "other".to_string()]
    );
}

#[test]
fn agent_may_pick_a_smaller_max_frame_size() {
    // 4096 = F0 F1 00
    let payload = agent_hello_payload("2.0", &[0xF0, 0xF1, 0x00], "pipelining");
    assert_eq!(decode(&payload).unwrap().max_frame_size, 4096);
}

#[test]
fn version_1_0_is_refused_with_bad_version() {
    let payload = agent_hello_payload("1.0", &VARINT_16384, "");
    assert_eq!(status_of(decode(&payload)), StatusCode::BAD_VERSION);
}

#[test]
fn future_major_version_is_refused_with_bad_version() {
    let payload = agent_hello_payload("3.0", &VARINT_16384, "");
    assert_eq!(status_of(decode(&payload)), StatusCode::BAD_VERSION);
}

#[test]
fn unparseable_version_is_invalid_not_bad_version() {
    for text in ["two.zero", "2", "2.", "0.0"] {
        let payload = agent_hello_payload(text, &VARINT_16384, "");
        assert_eq!(status_of(decode(&payload)), StatusCode::INVALID, "{text}");
    }
}

#[test]
fn max_frame_size_above_ours_is_refused() {
    // 20000 = F0 D3 08 > 16384
    let payload = agent_hello_payload("2.0", &[0xF0, 0xD3, 0x08], "");
    assert_eq!(status_of(decode(&payload)), StatusCode::BAD_FRAME_SIZE);
}

#[test]
fn max_frame_size_below_256_is_refused_and_256_is_accepted() {
    // 255 = FF 00, 256 = F0 01
    let too_small = agent_hello_payload("2.0", &[0xFF, 0x00], "");
    assert_eq!(status_of(decode(&too_small)), StatusCode::BAD_FRAME_SIZE);
    let minimum = agent_hello_payload("2.0", &[0xF0, 0x01], "");
    assert_eq!(decode(&minimum).unwrap().max_frame_size, 256);
}

#[test]
fn missing_version_is_no_vsn() {
    let mut p = kv_u32_raw("max-frame-size", &VARINT_16384);
    p.extend(kv_str("capabilities", ""));
    assert_eq!(status_of(decode(&p)), StatusCode::NO_VERSION);
}

#[test]
fn missing_max_frame_size_is_no_frame_size() {
    let mut p = kv_str("version", "2.0");
    p.extend(kv_str("capabilities", ""));
    assert_eq!(status_of(decode(&p)), StatusCode::NO_FRAME_SIZE);
}

#[test]
fn max_frame_size_must_be_an_integer() {
    let mut p = kv_str("version", "2.0");
    p.extend(kv_str("max-frame-size", "16384"));
    assert_eq!(status_of(decode(&p)), StatusCode::INVALID);
}

#[test]
fn version_must_be_a_string() {
    let mut p = kv_u32_small("version", 2);
    p.extend(kv_u32_raw("max-frame-size", &VARINT_16384));
    assert_eq!(status_of(decode(&p)), StatusCode::INVALID);
}

#[test]
fn unknown_items_are_skipped() {
    let mut p = kv_str("version", "2.0");
    p.extend(kv_str("x-vendor", "anything"));
    p.extend(kv_u32_raw("max-frame-size", &VARINT_16384));
    assert!(decode(&p).is_ok());
}

#[test]
fn an_empty_key_is_invalid() {
    let mut p = string("");
    p.push(0x08);
    p.extend(string("x"));
    assert_eq!(status_of(decode(&p)), StatusCode::INVALID);
}

#[test]
fn status_code_descriptions_follow_the_spop_table() {
    let table = [
        (0, "normal (no error occurred)"),
        (1, "I/O error"),
        (2, "a timeout occurred"),
        (3, "frame is too big"),
        (4, "invalid frame received"),
        (5, "version value not found"),
        (6, "max-frame-size value not found"),
        (7, "capabilities value not found"),
        (8, "unsupported version"),
        (9, "max-frame-size too big or too small"),
        (10, "payload fragmentation is not supported"),
        (11, "invalid interlaced frames"),
        (
            12,
            "frame-id not found (it does not match any referenced frame)",
        ),
        (13, "resource allocation error"),
        (99, "an unknown error occurred"),
    ];
    for (code, text) in table {
        assert_eq!(StatusCode(code).description(), Some(text), "status {code}");
    }
    assert_eq!(
        StatusCode(42).description(),
        None,
        "agent-defined codes have no description"
    );
}
