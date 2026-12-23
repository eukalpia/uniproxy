//! `mqtt_field_value` and `mqtt_is_valid` on hand-built packets. Each expected value is what
//! HAProxy's src/mqtt.c gives for the same bytes (the reading path is noted where it matters).

use std::borrow::Cow;
use std::path::PathBuf;

use uniproxy_acl::cond::{AclSet, Registry};
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::fetch::{ArgSpec, FetchDef};
use uniproxy_acl::sample::{Arg, Kind, Sample};

/// `bin(hex)`: a binary sample from hex digit pairs.
fn f_bin<'c>(_: &'c dyn uniproxy_acl::ctx::Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let h = match args.first()? {
        Arg::Str(h) => h.clone(),
        Arg::Int(v) => v.to_string(),
        Arg::Net(..) => return None,
    };
    let bytes: Option<Vec<u8>> = h
        .as_bytes()
        .chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok())
        .collect();
    Some(Sample::Bin(Cow::Owned(bytes?)))
}

static BIN: FetchDef = FetchDef {
    name: "bin",
    args: ArgSpec::Some { min: 1, max: 1 },
    out: Kind::Bin,
    f: f_bin,
    each: None,
};

fn set() -> AclSet {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("mqtt-tests");
    std::fs::create_dir_all(&dir).expect("mkdir");
    AclSet::with_registry(Registry::new().with_fetch(&BIN)).with_base_dir(dir)
}

fn run(expr: &str) -> Option<Sample<'static>> {
    let s = set();
    let e = s.expr(expr).unwrap_or_else(|err| panic!("compile {expr}: {err}"));
    let mut scratch = Scratch::default();
    e.eval(&TestCtx::default(), &mut scratch).map(|v| v.into_owned())
}

/// Whether the expression does not compile (a configuration error).
fn rejected(expr: &str) -> bool {
    set().expr(expr).is_err()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn field(msg: &[u8], ptype: &str, name: &str) -> Option<Sample<'static>> {
    run(&format!("bin({}),mqtt_field_value({ptype},{name})", hex(msg)))
}

fn valid(msg: &[u8]) -> Option<Sample<'static>> {
    run(&format!("bin({}),mqtt_is_valid", hex(msg)))
}

fn st(text: &str) -> Option<Sample<'static>> {
    Some(Sample::Str(Cow::Owned(text.as_bytes().to_vec())))
}

fn yes() -> Option<Sample<'static>> {
    Some(Sample::Bool(true))
}

fn no() -> Option<Sample<'static>> {
    Some(Sample::Bool(false))
}

/// A packet whose Remaining Length fits one byte.
fn packet(first: u8, body: &[u8]) -> Vec<u8> {
    let len = u8::try_from(body.len()).expect("short body");
    let mut v = vec![first, len];
    v.extend_from_slice(body);
    v
}

/// The start of a MQTT 3.1.1 CONNECT body: name, version 4, flags, keepalive 60.
fn v4_head(flags: u8) -> Vec<u8> {
    vec![0, 4, b'M', b'Q', b'T', b'T', 4, flags, 0, 60]
}

/// A MQTT 5.0 CONNECT with a Will: clean session, will QoS 1, session expiry 60, receive
/// maximum 10, will delay 5, payload format 0, content type "txt", will topic "a/b", will
/// payload "hi", client id "c1".
fn connect_v5_will() -> Vec<u8> {
    let mut b = vec![0, 4, b'M', b'Q', b'T', b'T', 5, 0x0E, 0, 10];
    b.extend([8, 0x11, 0, 0, 0, 60, 0x21, 0, 10]);
    b.extend([0, 2, b'c', b'1']);
    b.extend([13, 0x18, 0, 0, 0, 5, 0x01, 1, 0x03, 0, 3, b't', b'x', b't']);
    b.extend([0, 3, b'a', b'/', b'b', 0, 2, b'h', b'i']);
    packet(0x10, &b)
}

/// A MQTT 5.0 CONNACK: reason 0x87, receive maximum 20, reason string "ok".
fn connack_v5() -> Vec<u8> {
    packet(0x20, &[0, 0x87, 8, 0x21, 0, 20, 0x1F, 0, 2, b'o', b'k'])
}

// --- Fields of CONNECT and CONNACK ---------------------------------------------------------------

#[test]
fn connect_v311_fields() {
    let mut body = v4_head(0x02);
    body.extend([0, 2, b'c', b'1']);
    let p = packet(0x10, &body);
    assert_eq!(field(&p, "1", "flags"), st("2"));
    assert_eq!(field(&p, "connect", "protocol_name"), st("MQTT"));
    assert_eq!(field(&p, "CONNECT", "protocol_version"), st("4"));
    assert_eq!(field(&p, "Connect", "keepalive"), st("60"));
    assert_eq!(field(&p, "connect", "client_identifier"), st("c1"));
    // Absent strings and the MQTT 5.0 fields are no value.
    assert_eq!(field(&p, "connect", "will_topic"), None);
    assert_eq!(field(&p, "connect", "username"), None);
    assert_eq!(field(&p, "connect", "17"), None);
    assert_eq!(valid(&p), yes());
}

#[test]
fn connect_v5_fields_with_will() {
    let p = connect_v5_will();
    assert_eq!(valid(&p), yes());
    assert_eq!(field(&p, "connect", "flags"), st("14"));
    assert_eq!(field(&p, "connect", "protocol_version"), st("5"));
    assert_eq!(field(&p, "connect", "keepalive"), st("10"));
    assert_eq!(field(&p, "connect", "client_identifier"), st("c1"));
    assert_eq!(field(&p, "connect", "will_topic"), st("a/b"));
    assert_eq!(field(&p, "connect", "will_payload"), st("hi"));
    // MQTT 5.0 properties are named by their ID.
    assert_eq!(field(&p, "connect", "17"), st("60"));
    assert_eq!(field(&p, "connect", "17"), st("60"));
    assert_eq!(field(&p, "connect", "33"), st("10"));
    assert_eq!(field(&p, "connect", "33"), st("10"));
    assert_eq!(field(&p, "connect", "24"), st("5"));
    assert_eq!(field(&p, "connect", "24"), st("5"));
    assert_eq!(field(&p, "connect", "3"), st("txt"));
    assert_eq!(field(&p, "connect", "3"), st("txt"));
    // Payload format is sent as 1; message expiry is not sent and gives 0, not no value.
    assert_eq!(field(&p, "connect", "1"), st("1"));
    assert_eq!(field(&p, "connect", "2"), st("0"));
    assert_eq!(field(&p, "connect", "8"), None);
    assert_eq!(field(&p, "connect", "21"), None);
}

#[test]
fn connect_v5_will_fields_need_a_will() {
    let mut b = vec![0, 4, b'M', b'Q', b'T', b'T', 5, 0x02, 0, 10];
    b.extend([5, 0x11, 0, 0, 0, 60]);
    b.extend([0, 2, b'c', b'1']);
    let p = packet(0x10, &b);
    assert_eq!(valid(&p), yes());
    assert_eq!(field(&p, "connect", "17"), st("60"));
    // No Will flag: the Will fields are not in the packet.
    assert_eq!(field(&p, "connect", "1"), None);
    assert_eq!(field(&p, "connect", "24"), None);
    assert_eq!(field(&p, "connect", "will_payload"), None);
}

#[test]
fn connect_v31_protocol_and_empty_client() {
    let p = packet(0x10, &[0, 6, b'M', b'Q', b'I', b's', b'd', b'p', 3, 0, 0, 0, 0, 0]);
    assert_eq!(valid(&p), yes());
    assert_eq!(field(&p, "connect", "protocol_name"), st("MQIsdp"));
    assert_eq!(field(&p, "connect", "protocol_version"), st("3"));
    // An empty client identifier is no value.
    assert_eq!(field(&p, "connect", "client_identifier"), None);
    assert_eq!(field(&p, "connect", "17"), None);
}

#[test]
fn connack_v311_fields() {
    let p = packet(0x20, &[0, 0]);
    assert_eq!(valid(&p), yes());
    assert_eq!(field(&p, "connack", "reason_code"), st("0"));
    assert_eq!(field(&p, "2", "protocol_version"), st("4"));
    assert_eq!(field(&p, "2", "flags"), st("0"));
    assert_eq!(field(&p, "2", "17"), None);
}

#[test]
fn connack_v5_fields() {
    let p = connack_v5();
    assert_eq!(valid(&p), yes());
    assert_eq!(field(&p, "connack", "reason_code"), st("135"));
    assert_eq!(field(&p, "connack", "protocol_version"), st("5"));
    assert_eq!(field(&p, "connack", "33"), st("20"));
    assert_eq!(field(&p, "connack", "33"), st("20"));
    assert_eq!(field(&p, "connack", "31"), st("ok"));
    assert_eq!(field(&p, "connack", "31"), st("ok"));
    // Not sent: the number is 0, the string is no value.
    assert_eq!(field(&p, "connack", "17"), st("0"));
    assert_eq!(field(&p, "connack", "18"), None);
    assert_eq!(field(&p, "connack", "18"), None);
}

#[test]
fn packet_type_as_number_or_name_in_any_case() {
    let p = packet(0x10, &[0, 4, b'M', b'Q', b'T', b'T', 4, 2, 0, 0, 0, 0]);
    for t in ["1", "connect", "CONNECT", "Connect", "cOnNeCt"] {
        assert_eq!(field(&p, t, "flags"), st("2"), "type {t}");
    }
    let a = connack_v5();
    for t in ["2", "connack", "CONNACK"] {
        assert_eq!(field(&a, t, "reason_code"), st("135"), "type {t}");
    }
}

#[test]
fn field_of_the_wrong_packet_type_gives_no_value() {
    // The name is valid for CONNECT, but the bytes are a CONNACK.
    let p = connack_v5();
    assert_eq!(field(&p, "connect", "flags"), None);
    assert_eq!(field(&p, "connect", "keepalive"), None);
}

#[test]
fn field_names_are_checked_per_packet_type() {
    assert!(rejected("bin(10),mqtt_field_value(connect,reason_code)"));
    assert!(rejected("bin(10),mqtt_field_value(connack,client_identifier)"));
    assert!(rejected("bin(10),mqtt_field_value(connect,topic_alias)"));
    assert!(rejected("bin(10),mqtt_field_value(publish,flags)"));
    assert!(rejected("bin(10),mqtt_field_value(connect,nothing)"));
    assert!(rejected("bin(10),mqtt_field_value(0,flags)"));
    assert!(rejected("bin(10),mqtt_field_value(16,flags)"));
    assert!(rejected("bin(10),mqtt_field_value(pubish,flags)"));
    // HAProxy accepts the fields of the other packets and never finds them.
    assert!(rejected("bin(10),mqtt_field_value(publish,1)"));
    assert!(rejected("bin(10),mqtt_field_value(3,1)"));
    assert!(!rejected("bin(10),mqtt_field_value(connect,38)"));
    let p = connect_v5_will();
    // An unsupported property: named, accepted, never found.
    assert_eq!(field(&p, "connect", "38"), None);
}

// --- Packet types and fixed header -------------------------------------------------------------

#[test]
fn empty_and_short_input_need_more_data() {
    assert_eq!(valid(&[0x10]), None);
    assert_eq!(field(&[0x10], "connect", "flags"), None);
}

#[test]
fn truncated_connect_gives_no_value_at_every_length() {
    let p = connect_v5_will();
    assert_eq!(valid(&p), yes());
    for n in 1..p.len() {
        let part = &p[..n];
        assert_eq!(valid(part), None, "is_valid at {n} bytes");
        assert_eq!(field(part, "connect", "client_identifier"), None, "at {n} bytes");
        assert_eq!(field(part, "connect", "flags"), None, "at {n} bytes");
    }
}

#[test]
fn truncated_connack_gives_no_value_at_every_length() {
    let p = connack_v5();
    assert_eq!(valid(&p), yes());
    for n in 1..p.len() {
        let part = &p[..n];
        assert_eq!(valid(part), None, "is_valid at {n} bytes");
        assert_eq!(field(part, "connack", "reason_code"), None, "at {n} bytes");
    }
}

#[test]
fn remaining_length_longer_than_four_bytes_is_invalid() {
    let p = [0x10, 0x80, 0x80, 0x80, 0x80, 0x01, 0, 4, b'M', b'Q', b'T', b'T'];
    assert_eq!(valid(&p), no());
    assert_eq!(field(&p, "connect", "protocol_name"), None);
}

#[test]
fn four_byte_remaining_length_is_read_and_waits_for_data() {
    // 268 435 455 bytes are announced: more data is needed, nothing is allocated for them.
    let p = [0x10, 0xFF, 0xFF, 0xFF, 0x7F, 0, 4];
    assert_eq!(valid(&p), None);
    assert_eq!(field(&p, "connect", "protocol_name"), None);
}

#[test]
fn remaining_length_larger_than_the_data_needs_more_data() {
    let mut p = connack_v5();
    p[1] += 1;
    assert_eq!(valid(&p), None);
    assert_eq!(field(&p, "connack", "reason_code"), None);
}

#[test]
fn a_length_that_is_cut_short_is_not_a_length() {
    // Of the properties: the packet is whole, so it is wrong.
    assert_eq!(valid(&[0x20, 0x03, 0x00, 0x00, 0x80]), no());
    // Of the packet: the rest may still come.
    assert_eq!(valid(&[0x20, 0x80]), None);
    assert_eq!(valid(&[0x20, 0xFF, 0xFF, 0xFF]), None);
}

#[test]
fn what_follows_the_packet_is_the_next_one() {
    let mut p = connect_v5_will();
    p.extend_from_slice(&[0xC0, 0x00]);
    assert_eq!(valid(&p), yes());
    // Two bytes are MQTT 3.1.1, whatever comes after them.
    let two = [0x20, 0x02, 0x00, 0x03, 0xD0, 0x00];
    assert_eq!(valid(&two), yes());
    assert_eq!(field(&two, "connack", "protocol_version"), st("4"));
}

#[test]
fn wrong_fixed_header_flags_are_invalid() {
    let mut connect = connect_v5_will();
    connect[0] = 0x11;
    assert_eq!(valid(&connect), no());
    // SUBSCRIBE must have flags 2; PUBREL must have flags 2.
    assert_eq!(valid(&[0x80, 0x02, 0x00, 0x01]), no());
    assert_eq!(valid(&[0x60, 0x02, 0x00, 0x01]), no());
}

#[test]
fn publish_is_never_valid_here_but_waits_for_its_data() {
    // PUBLISH takes any flags; HAProxy parses only CONNECT and CONNACK, so a whole PUBLISH
    // is invalid.
    assert_eq!(valid(&[0x3F, 0x03, 0, 1, b'a']), no());
    assert_eq!(valid(&[0x3F, 0x05, 0, 1]), None);
}

// --- CONNECT rules -----------------------------------------------------------------------------

#[test]
fn protocol_name_and_version_are_checked() {
    let bad_name = packet(0x10, &[0, 4, b'M', b'Q', b'X', b'X', 4, 2, 0, 0, 0, 0]);
    assert_eq!(valid(&bad_name), no());
    let lower = packet(0x10, &[0, 4, b'm', b'q', b't', b't', 4, 2, 0, 0, 0, 0]);
    assert_eq!(valid(&lower), yes());
    for version in [2u8, 6] {
        let p = packet(0x10, &[0, 4, b'M', b'Q', b'T', b'T', version, 2, 0, 0, 0, 0]);
        assert_eq!(valid(&p), no(), "version {version}");
    }
}

#[test]
fn reserved_flag_bit_must_be_zero() {
    let p = packet(0x10, &v4_head(0x03));
    assert_eq!(valid(&p), no());
}

#[test]
fn will_qos_must_not_be_three() {
    assert_eq!(valid(&packet(0x10, &v4_head(0x1C))), no());
    // QoS 2 with a Will is fine.
    let mut body = v4_head(0x14);
    body.extend([0, 2, b'c', b'1', 0, 1, b't', 0, 1, b'p']);
    assert_eq!(valid(&packet(0x10, &body)), yes());
}

#[test]
fn will_bits_need_the_will_flag() {
    assert_eq!(valid(&packet(0x10, &v4_head(0x08))), no());
    assert_eq!(valid(&packet(0x10, &v4_head(0x20))), no());
}

#[test]
fn version_3_1_1_password_needs_a_user_name() {
    let mut body = v4_head(0x40);
    body.extend([0, 2, b'c', b'1', 0, 1, b'p']);
    assert_eq!(valid(&packet(0x10, &body)), no());
    // MQTT 3.1 does not have that rule.
    let mut old = vec![0, 6, b'M', b'Q', b'I', b's', b'd', b'p', 3, 0x40, 0, 60];
    old.extend([0, 2, b'c', b'1', 0, 1, b'p']);
    assert_eq!(valid(&packet(0x10, &old)), yes());
}

#[test]
fn duplicate_property_is_invalid() {
    let mut body = vec![0, 4, b'M', b'Q', b'T', b'T', 5, 0x02, 0, 10];
    body.extend([6, 0x21, 0, 10, 0x21, 0, 11]);
    body.extend([0, 0]);
    assert_eq!(valid(&packet(0x10, &body)), no());
    let mut twice = vec![0, 4, b'M', b'Q', b'T', b'T', 5, 0x02, 0, 10];
    twice.extend([10, 0x11, 0, 0, 0, 1, 0x11, 0, 0, 0, 2]);
    twice.extend([0, 0]);
    assert_eq!(valid(&packet(0x10, &twice)), no());
}

#[test]
fn zero_receive_maximum_is_invalid() {
    let mut body = vec![0, 4, b'M', b'Q', b'T', b'T', 5, 0x02, 0, 10];
    body.extend([3, 0x21, 0, 0, 0, 0]);
    assert_eq!(valid(&packet(0x10, &body)), no());
    let zero_max = packet(0x20, &[0, 0, 3, 0x21, 0, 0]);
    assert_eq!(valid(&zero_max), no());
}

#[test]
fn authentication_data_needs_a_method() {
    let mut body = vec![0, 4, b'M', b'Q', b'T', b'T', 5, 0x02, 0, 10];
    body.extend([4, 0x16, 0, 1, b'x', 0, 2, b'c', b'1']);
    assert_eq!(valid(&packet(0x10, &body)), no());
}

#[test]
fn payload_format_indicator_is_zero_or_one() {
    let mut body = vec![0, 4, b'M', b'Q', b'T', b'T', 5, 0x0C, 0, 10];
    body.extend([0, 0, 2, 0x01, 2]);
    body.extend([0, 2, b'c', b'1', 0, 1, b't', 0, 1, b'p']);
    assert_eq!(valid(&packet(0x10, &body)), no());
}

// --- Oversized input ---------------------------------------------------------------------------

#[test]
fn string_that_runs_past_the_packet_is_invalid() {
    // The client identifier claims 5 bytes; the packet says 14 bytes in all, and the input has
    // 3 more bytes than that. HAProxy reads them and then finds the size is wrong.
    let mut p = vec![0x10, 14];
    p.extend([0, 4, b'M', b'Q', b'T', b'T', 4, 2, 0, 60, 0, 5, b'c', b'1', b'x', b'y', b'z']);
    assert_eq!(valid(&p), no());
    assert_eq!(field(&p, "connect", "client_identifier"), None);
}

#[test]
fn string_longer_than_the_input_is_invalid() {
    let p = packet(0x10, &[0, 4, b'M', b'Q', b'T', b'T', 4, 2, 0, 60, 0, 16]);
    assert_eq!(valid(&p), no());
}

// --- CONNACK rules -----------------------------------------------------------------------------

#[test]
fn connack_v311_reason_code_is_0_to_5() {
    assert_eq!(valid(&packet(0x20, &[0, 5])), yes());
    assert_eq!(valid(&packet(0x20, &[0, 6])), no());
    assert_eq!(valid(&packet(0x20, &[0x02, 0])), no());
}

#[test]
fn connack_v5_empty_assigned_client_id_is_invalid() {
    let p = packet(0x20, &[0, 0, 3, 0x12, 0, 0]);
    assert_eq!(valid(&p), no());
}

#[test]
fn connack_v5_flag_bits_1_to_7_must_be_zero() {
    let p = packet(0x20, &[0x02, 0x00, 0x00]);
    assert_eq!(valid(&p), no());
}

#[test]
fn connack_v5_boolean_properties_are_zero_or_one() {
    let p = packet(0x20, &[0, 0, 2, 0x25, 2]);
    assert_eq!(valid(&p), no());
    let ok = packet(0x20, &[0, 0, 2, 0x25, 1]);
    assert_eq!(valid(&ok), yes());
    assert_eq!(field(&ok, "connack", "37"), st("1"));
}

#[test]
fn unknown_or_user_property_is_invalid_or_no_value() {
    // Property 0x01 is not one of CONNACK's.
    assert_eq!(valid(&packet(0x20, &[0, 0, 2, 0x01, 1])), no());
    // A user property may repeat; it is read and checked, but not kept.
    let p = packet(0x20, &[0, 0, 14, 0x26, 0, 1, b'k', 0, 1, b'v', 0x26, 0, 1, b'a', 0, 1, b'b']);
    assert_eq!(valid(&p), yes());
    assert_eq!(field(&p, "connack", "38"), None);
    assert_eq!(field(&p, "connack", "reason_code"), st("0"));
}
