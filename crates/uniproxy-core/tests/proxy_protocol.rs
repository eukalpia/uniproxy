use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use proptest::prelude::*;
use uniproxy_core::proxy_protocol::{
    MAX_V1_LINE, MAX_V2_HEADER, ProxyError, ProxyHeader, ProxyInfo, Shown, Ssl, Tlvs, V2, encode_v1, encode_v2, fields_of,
    kind, parse,
};

const V2_SIG: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

fn v4(a: [u8; 4], port: u16) -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(a), port))
}

fn v6(seg: [u16; 8], port: u16) -> SocketAddr {
    SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(seg), port, 0, 0))
}

fn hdr(src: SocketAddr, dst: SocketAddr) -> ProxyHeader {
    ProxyHeader { src, dst }
}

fn encoded_v1(h: &ProxyHeader) -> Vec<u8> {
    let mut out = Vec::new();
    encode_v1(h, &mut out);
    out
}

fn encoded_v2(h: &ProxyHeader) -> Vec<u8> {
    let mut out = Vec::new();
    encode_v2(h, &mut out);
    out
}

/// Builds a v2 header: signature, ver/cmd, family byte, length, then `body` (address block + TLVs).
fn v2_raw(ver_cmd: u8, fam: u8, body: &[u8]) -> Vec<u8> {
    let mut out = V2_SIG.to_vec();
    out.push(ver_cmd);
    out.push(fam);
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn v2_inet_body(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&src);
    b.extend_from_slice(&dst);
    b.extend_from_slice(&sport.to_be_bytes());
    b.extend_from_slice(&dport.to_be_bytes());
    b
}

fn v2_inet6_body(src: [u8; 16], dst: [u8; 16], sport: u16, dport: u16) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&src);
    b.extend_from_slice(&dst);
    b.extend_from_slice(&sport.to_be_bytes());
    b.extend_from_slice(&dport.to_be_bytes());
    b
}

fn tlv(kind: u8, value: &[u8]) -> Vec<u8> {
    let mut t = vec![kind];
    t.extend_from_slice(&(value.len() as u16).to_be_bytes());
    t.extend_from_slice(value);
    t
}

fn proxied(src: SocketAddr, dst: SocketAddr) -> ProxyInfo {
    ProxyInfo::Proxied(hdr(src, dst))
}

// ---------------------------------------------------------------- v1: spec examples

#[test]
fn v1_tcp4_spec_example() {
    let line = b"PROXY TCP4 192.168.0.1 192.168.0.11 56324 443\r\nGET / HTTP/1.1\r\n";
    let (info, n) = parse(line).unwrap().unwrap();
    assert_eq!(
        info,
        proxied(v4([192, 168, 0, 1], 56324), v4([192, 168, 0, 11], 443))
    );
    assert_eq!(n, "PROXY TCP4 192.168.0.1 192.168.0.11 56324 443\r\n".len());
    assert_eq!(&line[n..], b"GET / HTTP/1.1\r\n");
}

#[test]
fn v1_tcp6_spec_example() {
    let line = b"PROXY TCP6 2001:db8::1 2001:DB8::2 1234 65535\r\n";
    let (info, n) = parse(line).unwrap().unwrap();
    assert_eq!(
        info,
        proxied(
            v6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1], 1234),
            v6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2], 65535)
        )
    );
    assert_eq!(n, line.len());
}

#[test]
fn v1_unknown_is_local() {
    let (info, n) = parse(b"PROXY UNKNOWN\r\n").unwrap().unwrap();
    assert_eq!(info, ProxyInfo::Local);
    assert_eq!(n, 15);
}

#[test]
fn v1_unknown_ignores_everything_up_to_crlf() {
    let (info, n) = parse(b"PROXY UNKNOWN ffff:ffff 65535 \xff\x00 junk\r\nrest")
        .unwrap()
        .unwrap();
    assert_eq!(info, ProxyInfo::Local);
    assert_eq!(n, b"PROXY UNKNOWN ffff:ffff 65535 \xff\x00 junk\r\n".len());
}

// ---------------------------------------------------------------- v1: strictness

#[test]
fn v1_rejects_extra_space_between_fields() {
    for bad in [
        &b"PROXY  TCP4 1.2.3.4 5.6.7.8 1 2\r\n"[..],
        b"PROXY TCP4  1.2.3.4 5.6.7.8 1 2\r\n",
        b"PROXY TCP4 1.2.3.4 5.6.7.8 1 2 \r\n",
        b"PROXY TCP4 1.2.3.4 5.6.7.8 1  2\r\n",
        b"PROXY TCP4 1.2.3.4\t5.6.7.8 1 2\r\n",
    ] {
        assert_eq!(
            parse(bad),
            Err(ProxyError::MalformedV1),
            "{:?}",
            String::from_utf8_lossy(bad)
        );
    }
}

#[test]
fn v1_rejects_port_out_of_range_or_signed_or_padded() {
    for bad in [
        &b"PROXY TCP4 1.2.3.4 5.6.7.8 65536 2\r\n"[..],
        b"PROXY TCP4 1.2.3.4 5.6.7.8 1 99999\r\n",
        b"PROXY TCP4 1.2.3.4 5.6.7.8 +1 2\r\n",
        b"PROXY TCP4 1.2.3.4 5.6.7.8 -1 2\r\n",
        b"PROXY TCP4 1.2.3.4 5.6.7.8 01 2\r\n",
        b"PROXY TCP4 1.2.3.4 5.6.7.8 1 \r\n",
        b"PROXY TCP4 1.2.3.4 5.6.7.8 1 0x10\r\n",
    ] {
        assert_eq!(
            parse(bad),
            Err(ProxyError::MalformedV1),
            "{:?}",
            String::from_utf8_lossy(bad)
        );
    }
}

#[test]
fn v1_accepts_port_bounds() {
    let (info, _) = parse(b"PROXY TCP4 1.2.3.4 5.6.7.8 0 65535\r\n")
        .unwrap()
        .unwrap();
    assert_eq!(info, proxied(v4([1, 2, 3, 4], 0), v4([5, 6, 7, 8], 65535)));
}

#[test]
fn v1_rejects_ipv4_with_too_few_or_too_many_octets() {
    for bad in [
        &b"PROXY TCP4 1.2.3 5.6.7.8 1 2\r\n"[..],
        b"PROXY TCP4 1.2.3.4.5 5.6.7.8 1 2\r\n",
        b"PROXY TCP4 1.2.3.4. 5.6.7.8 1 2\r\n",
        b"PROXY TCP4 1..3.4 5.6.7.8 1 2\r\n",
        b"PROXY TCP4 256.2.3.4 5.6.7.8 1 2\r\n",
        b"PROXY TCP4 1.2.3.4 5.6.7.8. 1 2\r\n",
    ] {
        assert_eq!(
            parse(bad),
            Err(ProxyError::MalformedV1),
            "{:?}",
            String::from_utf8_lossy(bad)
        );
    }
}

#[test]
fn v1_rejects_ipv4_leading_zeros() {
    for bad in [
        &b"PROXY TCP4 01.2.3.4 5.6.7.8 1 2\r\n"[..],
        b"PROXY TCP4 1.2.3.04 5.6.7.8 1 2\r\n",
        b"PROXY TCP4 1.2.003.4 5.6.7.8 1 2\r\n",
    ] {
        assert_eq!(
            parse(bad),
            Err(ProxyError::MalformedV1),
            "{:?}",
            String::from_utf8_lossy(bad)
        );
    }
}

#[test]
fn v1_accepts_single_zero_octet() {
    let (info, _) = parse(b"PROXY TCP4 0.0.0.0 10.0.0.1 0 80\r\n")
        .unwrap()
        .unwrap();
    assert_eq!(info, proxied(v4([0, 0, 0, 0], 0), v4([10, 0, 0, 1], 80)));
}

#[test]
fn v1_family_must_match_address_kind() {
    assert_eq!(
        parse(b"PROXY TCP4 2001:db8::1 5.6.7.8 1 2\r\n"),
        Err(ProxyError::MalformedV1)
    );
    assert_eq!(
        parse(b"PROXY TCP6 1.2.3.4 2001:db8::2 1 2\r\n"),
        Err(ProxyError::MalformedV1)
    );
    assert_eq!(
        parse(b"PROXY TCP6 2001:db8::1 1.2.3.4 1 2\r\n"),
        Err(ProxyError::MalformedV1)
    );
}

#[test]
fn v1_rejects_unknown_protocol_names_and_lowercase() {
    for bad in [
        &b"PROXY TCP5 1.2.3.4 5.6.7.8 1 2\r\n"[..],
        b"PROXY tcp4 1.2.3.4 5.6.7.8 1 2\r\n",
        b"PROXY UDP4 1.2.3.4 5.6.7.8 1 2\r\n",
        b"PROXY UNKNOWNX\r\n",
        b"PROXY \r\n",
        b"PROXY TCP4\r\n",
    ] {
        assert_eq!(
            parse(bad),
            Err(ProxyError::MalformedV1),
            "{:?}",
            String::from_utf8_lossy(bad)
        );
    }
}

#[test]
fn v1_bare_lf_is_not_a_line_end() {
    // A bare LF can never be part of a valid line, so it is an error at once (no waiting).
    assert_eq!(
        parse(b"PROXY TCP4 1.2.3.4 5.6.7.8 1 2\n"),
        Err(ProxyError::MalformedV1)
    );
    // A bare CR in the middle of a TCP4 line is malformed.
    assert_eq!(
        parse(b"PROXY TCP4 1.2.3.4\r5.6.7.8 1 2\r\n"),
        Err(ProxyError::MalformedV1)
    );
}

#[test]
fn v1_line_limit_is_107_bytes_including_crlf() {
    // 107 bytes exactly: accepted.
    let mut line = b"PROXY UNKNOWN ".to_vec();
    line.resize(MAX_V1_LINE - 2, b'x');
    line.extend_from_slice(b"\r\n");
    assert_eq!(line.len(), MAX_V1_LINE);
    assert_eq!(
        parse(&line).unwrap().unwrap(),
        (ProxyInfo::Local, MAX_V1_LINE)
    );

    // 108 bytes: CRLF would sit at 106..108, so it is too long.
    let mut long = b"PROXY UNKNOWN ".to_vec();
    long.resize(MAX_V1_LINE - 1, b'x');
    long.extend_from_slice(b"\r\n");
    assert_eq!(parse(&long), Err(ProxyError::V1TooLong));
}

#[test]
fn v1_without_crlf_within_limit_is_error_not_wait() {
    let mut buf = b"PROXY UNKNOWN ".to_vec();
    buf.resize(MAX_V1_LINE, b'a');
    assert_eq!(parse(&buf), Err(ProxyError::V1TooLong));
    // One byte short of the limit still waits.
    assert_eq!(parse(&buf[..MAX_V1_LINE - 1]), Ok(None));
}

#[test]
fn v1_worst_case_ipv6_line_fits_in_limit() {
    let h = hdr(v6([0xffff; 8], 65535), v6([0xffff; 8], 65535));
    let line = encoded_v1(&h);
    assert_eq!(line.len(), 104);
    assert!(line.len() <= MAX_V1_LINE);
}

// ---------------------------------------------------------------- v1: partial input

#[test]
fn v1_every_prefix_of_valid_line_is_none() {
    let line = b"PROXY TCP6 2001:db8::1 2001:db8::2 56324 443\r\nBODY";
    let end = line.len() - 4; // header ends at the CRLF
    for n in 0..end {
        assert_eq!(parse(&line[..n]), Ok(None), "prefix of length {n}");
    }
    let (_, consumed) = parse(&line[..end]).unwrap().unwrap();
    assert_eq!(consumed, end);
}

#[test]
fn v1_every_prefix_of_unknown_line_is_none() {
    let line = b"PROXY UNKNOWN whatever\r\n";
    for n in 0..line.len() - 2 {
        assert_eq!(parse(&line[..n]), Ok(None), "prefix of length {n}");
    }
}

#[test]
fn v1_prefix_that_cannot_be_a_header_fails_immediately() {
    assert!(matches!(parse(b"PROXX"), Err(ProxyError::NotProxyHeader)));
    assert!(matches!(parse(b"X"), Err(ProxyError::NotProxyHeader)));
    assert!(matches!(parse(b"PROXY X"), Err(ProxyError::MalformedV1)));
    assert!(matches!(
        parse(b"PROXY TCP4 1.2.3.4 5.6.7.8 65536"),
        Err(ProxyError::MalformedV1)
    ));
    assert!(matches!(
        parse(b"PROXY TCP4 256.2"),
        Err(ProxyError::MalformedV1)
    ));
    assert!(matches!(
        parse(b"PROXY TCP4 1.2.3.4 5.6.7.8 01"),
        Err(ProxyError::MalformedV1)
    ));
    assert!(matches!(
        parse(b"PROXY TCP4 1.2.3.4 5.6.7.8 1 2 3"),
        Err(ProxyError::MalformedV1)
    ));
    assert!(matches!(
        parse(b"PROXY TCP4 1.2.3.4 5.6.7.8 1 2 "),
        Err(ProxyError::MalformedV1)
    ));
}

#[test]
fn v1_short_prefixes_wait() {
    assert_eq!(parse(b""), Ok(None));
    assert_eq!(parse(b"P"), Ok(None));
    assert_eq!(parse(b"PROXY"), Ok(None));
    assert_eq!(parse(b"PROXY "), Ok(None));
    assert_eq!(parse(b"PROXY TCP"), Ok(None));
    assert_eq!(parse(b"PROXY TCP4 1.2.3.4 5.6.7.8 6553"), Ok(None));
    assert_eq!(parse(b"PROXY TCP4 1.2.3.4 5.6.7.8 1 2\r"), Ok(None));
}

// ---------------------------------------------------------------- v2: spec examples

#[test]
fn v2_proxy_inet_example() {
    let mut buf = v2_raw(
        0x21,
        0x11,
        &v2_inet_body([192, 168, 0, 1], [192, 168, 0, 11], 56324, 443),
    );
    buf.extend_from_slice(b"GET /");
    let (info, n) = parse(&buf).unwrap().unwrap();
    assert_eq!(
        info,
        proxied(v4([192, 168, 0, 1], 56324), v4([192, 168, 0, 11], 443))
    );
    assert_eq!(n, 16 + 12);
}

#[test]
fn v2_proxy_inet6_example() {
    let src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let dst = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let buf = v2_raw(0x21, 0x21, &v2_inet6_body(src, dst, 1234, 80));
    let (info, n) = parse(&buf).unwrap().unwrap();
    assert_eq!(
        info,
        proxied(
            v6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1], 1234),
            v6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2], 80)
        )
    );
    assert_eq!(n, 16 + 36);
}

#[test]
fn v2_local_skips_address_block_and_ignores_family() {
    // Address block present with a family that is not parsed for LOCAL: must still be skipped.
    let body = [0xAB; 40];
    let buf = v2_raw(0x20, 0x31, &body);
    assert_eq!(parse(&buf).unwrap().unwrap(), (ProxyInfo::Local, 16 + 40));
    // Empty LOCAL header.
    let empty = v2_raw(0x20, 0x00, &[]);
    assert_eq!(parse(&empty).unwrap().unwrap(), (ProxyInfo::Local, 16));
}

#[test]
fn v2_proxy_unspec_is_local() {
    let buf = v2_raw(0x21, 0x00, &[]);
    assert_eq!(parse(&buf).unwrap().unwrap(), (ProxyInfo::Local, 16));
    let with_body = v2_raw(0x21, 0x00, &[1, 2, 3, 4, 5]);
    assert_eq!(parse(&with_body).unwrap().unwrap(), (ProxyInfo::Local, 21));
}

#[test]
fn v2_tlvs_are_skipped_and_counted() {
    let mut body = v2_inet_body([1, 2, 3, 4], [5, 6, 7, 8], 1, 2);
    body.extend(tlv(0x01, b"h2"));
    body.extend(tlv(0x04, &[]));
    body.extend(tlv(0x20, &[0x01, 0, 0, 0, 0]));
    let total = 16 + body.len();
    let mut buf = v2_raw(0x21, 0x11, &body);
    buf.extend_from_slice(b"payload");
    let (info, n) = parse(&buf).unwrap().unwrap();
    assert_eq!(info, proxied(v4([1, 2, 3, 4], 1), v4([5, 6, 7, 8], 2)));
    assert_eq!(n, total);
}

// ---------------------------------------------------------------- v2: strictness

#[test]
fn v2_wrong_version_is_rejected() {
    let buf = v2_raw(0x11, 0x11, &v2_inet_body([1; 4], [2; 4], 1, 2));
    assert_eq!(parse(&buf), Err(ProxyError::UnsupportedVersion(1)));
    let buf = v2_raw(0x31, 0x00, &[]);
    assert_eq!(parse(&buf), Err(ProxyError::UnsupportedVersion(3)));
}

#[test]
fn v2_command_above_one_is_rejected() {
    let buf = v2_raw(0x22, 0x00, &[]);
    assert_eq!(parse(&buf), Err(ProxyError::UnsupportedCommand(2)));
    let buf = v2_raw(0x2F, 0x00, &[]);
    assert_eq!(parse(&buf), Err(ProxyError::UnsupportedCommand(15)));
}

#[test]
fn v2_unix_and_datagram_families_are_unsupported() {
    let body = [0u8; 216];
    for fam in [0x31, 0x32] {
        let buf = v2_raw(0x21, fam, &body);
        assert_eq!(
            parse(&buf),
            Err(ProxyError::Unsupported(fam)),
            "fam {fam:#x}"
        );
    }
    for fam in [0x12, 0x22] {
        let buf = v2_raw(0x21, fam, &[0u8; 36]);
        assert_eq!(
            parse(&buf),
            Err(ProxyError::Unsupported(fam)),
            "fam {fam:#x}"
        );
    }
}

#[test]
fn v2_invalid_family_byte_is_rejected() {
    for fam in [0x01, 0x10, 0x13, 0x30, 0x41, 0xff] {
        let buf = v2_raw(0x21, fam, &[0u8; 36]);
        assert_eq!(
            parse(&buf),
            Err(ProxyError::InvalidFamily(fam)),
            "fam {fam:#x}"
        );
    }
}

#[test]
fn v2_address_length_must_cover_family() {
    let short4 = v2_raw(0x21, 0x11, &[0u8; 11]);
    assert_eq!(
        parse(&short4),
        Err(ProxyError::AddressTooShort {
            family: 0x11,
            len: 11
        })
    );
    let short6 = v2_raw(0x21, 0x21, &[0u8; 35]);
    assert_eq!(
        parse(&short6),
        Err(ProxyError::AddressTooShort {
            family: 0x21,
            len: 35
        })
    );
    let empty = v2_raw(0x21, 0x11, &[]);
    assert_eq!(
        parse(&empty),
        Err(ProxyError::AddressTooShort {
            family: 0x11,
            len: 0
        })
    );
}

#[test]
fn v2_tlv_past_end_is_rejected() {
    // TLV header claims 10 bytes of value but only 2 remain.
    let mut body = v2_inet_body([1; 4], [2; 4], 1, 2);
    body.extend_from_slice(&[0x01, 0x00, 0x0A, 0xAA, 0xBB]);
    let buf = v2_raw(0x21, 0x11, &body);
    assert_eq!(parse(&buf), Err(ProxyError::MalformedTlv));
    // TLV header itself truncated: 2 bytes left, a TLV header needs 3.
    let mut body = v2_inet_body([1; 4], [2; 4], 1, 2);
    body.extend_from_slice(&[0x01, 0x00]);
    let buf = v2_raw(0x21, 0x11, &body);
    assert_eq!(parse(&buf), Err(ProxyError::MalformedTlv));
}

#[test]
fn v2_header_size_limit_is_decided_from_length_field() {
    // Only the fixed 16 bytes are present, but the declared size is already too large.
    let mut buf = V2_SIG.to_vec();
    buf.push(0x21);
    buf.push(0x11);
    let too_big = (MAX_V2_HEADER - 16 + 1) as u16;
    buf.extend_from_slice(&too_big.to_be_bytes());
    assert_eq!(
        parse(&buf),
        Err(ProxyError::HeaderTooLarge {
            len: MAX_V2_HEADER + 1
        })
    );
}

#[test]
fn v2_header_of_exactly_max_size_is_accepted() {
    let mut body = v2_inet_body([1; 4], [2; 4], 1, 2);
    // Fill the rest with a NOOP TLV so the total is exactly MAX_V2_HEADER.
    let filler = MAX_V2_HEADER - 16 - body.len() - 3;
    body.extend(tlv(0x04, &vec![0u8; filler]));
    let buf = v2_raw(0x21, 0x11, &body);
    assert_eq!(buf.len(), MAX_V2_HEADER);
    assert_eq!(parse(&buf).unwrap().unwrap().1, MAX_V2_HEADER);
    assert_eq!(parse(&buf[..MAX_V2_HEADER - 1]), Ok(None));
}

// ---------------------------------------------------------------- v2: partial input

#[test]
fn v2_every_prefix_of_valid_header_is_none() {
    let mut body = v2_inet6_body([0x20; 16], [0x21; 16], 5, 6);
    body.extend(tlv(0x02, b"example.test"));
    let buf = v2_raw(0x21, 0x21, &body);
    for n in 0..buf.len() {
        assert_eq!(parse(&buf[..n]), Ok(None), "prefix of length {n}");
    }
    assert_eq!(parse(&buf).unwrap().unwrap().1, buf.len());
}

#[test]
fn v2_local_every_prefix_is_none() {
    let buf = v2_raw(0x20, 0x00, &[7u8; 20]);
    for n in 0..buf.len() {
        assert_eq!(parse(&buf[..n]), Ok(None), "prefix of length {n}");
    }
}

#[test]
fn v2_bad_signature_fails_at_first_mismatching_byte() {
    assert_eq!(parse(&[0x0D, 0x0B]), Err(ProxyError::NotProxyHeader));
    let mut sig = V2_SIG;
    sig[4] = 0x01;
    assert_eq!(parse(&sig[..6]), Err(ProxyError::NotProxyHeader));
    assert_eq!(parse(&sig), Err(ProxyError::NotProxyHeader));
    // The unmodified 12-byte signature alone is a valid prefix.
    assert_eq!(parse(&V2_SIG), Ok(None));
}

#[test]
fn v2_bad_version_fails_before_rest_arrives() {
    // Exactly 13 bytes: signature plus a bad version byte.
    let mut buf = V2_SIG.to_vec();
    buf.push(0x10);
    assert_eq!(parse(&buf), Err(ProxyError::UnsupportedVersion(1)));
}

#[test]
fn v2_bad_family_fails_before_length_arrives() {
    let mut buf = V2_SIG.to_vec();
    buf.push(0x21);
    buf.push(0x13);
    assert_eq!(parse(&buf), Err(ProxyError::InvalidFamily(0x13)));
}

// ---------------------------------------------------------------- nothing panics

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
        if let Ok(Some((_, n))) = parse(&bytes) {
            prop_assert!(n <= bytes.len());
        }
    }

    #[test]
    fn arbitrary_bytes_after_v1_prefix_never_panic(
        tail in proptest::collection::vec(any::<u8>(), 0..300),
    ) {
        let mut bytes = b"PROXY ".to_vec();
        bytes.extend_from_slice(&tail);
        if let Ok(Some((_, n))) = parse(&bytes) {
            prop_assert!(n <= bytes.len());
        }
    }

    #[test]
    fn arbitrary_bytes_after_v2_signature_never_panic(
        ver_cmd in any::<u8>(),
        fam in any::<u8>(),
        tail in proptest::collection::vec(any::<u8>(), 0..300),
    ) {
        let mut bytes = V2_SIG.to_vec();
        bytes.push(ver_cmd);
        bytes.push(fam);
        bytes.extend_from_slice(&tail);
        if let Ok(Some((_, n))) = parse(&bytes) {
            prop_assert!(n <= bytes.len());
        }
    }
}

// ---------------------------------------------------------------- round trips

fn arb_v4_header() -> impl Strategy<Value = ProxyHeader> {
    (
        any::<[u8; 4]>(),
        any::<u16>(),
        any::<[u8; 4]>(),
        any::<u16>(),
    )
        .prop_map(|(a, ap, b, bp)| hdr(v4(a, ap), v4(b, bp)))
}

fn arb_v6_header() -> impl Strategy<Value = ProxyHeader> {
    (any::<u128>(), any::<u16>(), any::<u128>(), any::<u16>()).prop_map(|(a, ap, b, bp)| {
        hdr(
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(a), ap, 0, 0)),
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(b), bp, 0, 0)),
        )
    })
}

fn expect_proxied(info: ProxyInfo) -> ProxyHeader {
    match info {
        ProxyInfo::Proxied(h) => h,
        ProxyInfo::Local => panic!("expected Proxied, got Local"),
    }
}

proptest! {
    #[test]
    fn v1_round_trip_ipv4(h in arb_v4_header()) {
        let line = encoded_v1(&h);
        prop_assert!(line.len() <= MAX_V1_LINE);
        let (info, n) = parse(&line).unwrap().unwrap();
        prop_assert_eq!(n, line.len());
        prop_assert_eq!(expect_proxied(info), h);
    }

    #[test]
    fn v1_round_trip_ipv6(h in arb_v6_header()) {
        let line = encoded_v1(&h);
        prop_assert!(line.len() <= MAX_V1_LINE);
        let (info, n) = parse(&line).unwrap().unwrap();
        prop_assert_eq!(n, line.len());
        prop_assert_eq!(expect_proxied(info), h);
    }

    #[test]
    fn v2_round_trip_ipv4(h in arb_v4_header()) {
        let buf = encoded_v2(&h);
        prop_assert_eq!(buf.len(), 16 + 12);
        let (info, n) = parse(&buf).unwrap().unwrap();
        prop_assert_eq!(n, buf.len());
        prop_assert_eq!(expect_proxied(info), h);
    }

    #[test]
    fn v2_round_trip_ipv6(h in arb_v6_header()) {
        let buf = encoded_v2(&h);
        prop_assert_eq!(buf.len(), 16 + 36);
        let (info, n) = parse(&buf).unwrap().unwrap();
        prop_assert_eq!(n, buf.len());
        prop_assert_eq!(expect_proxied(info), h);
    }

    #[test]
    fn every_prefix_of_valid_v1_header_is_none(h in arb_v6_header()) {
        let line = encoded_v1(&h);
        for n in 0..line.len() {
            prop_assert_eq!(parse(&line[..n]), Ok(None));
        }
    }

    #[test]
    fn every_prefix_of_valid_v1_ipv4_header_is_none(h in arb_v4_header()) {
        let line = encoded_v1(&h);
        for n in 0..line.len() {
            prop_assert_eq!(parse(&line[..n]), Ok(None));
        }
    }

    #[test]
    fn every_prefix_of_valid_v2_header_is_none(h in arb_v6_header(), noop in 0usize..40) {
        let mut buf = encoded_v2(&h);
        if noop >= 3 {
            // Append a NOOP TLV and fix up the length field.
            buf.extend(tlv(0x04, &vec![0u8; noop - 3]));
            let len = (buf.len() - 16) as u16;
            buf[14..16].copy_from_slice(&len.to_be_bytes());
        }
        for n in 0..buf.len() {
            prop_assert_eq!(parse(&buf[..n]), Ok(None));
        }
        prop_assert_eq!(parse(&buf).unwrap().unwrap().1, buf.len());
    }
}

/// As HAProxy does it: the IPv4 address is written as an IPv6 one.
#[test]
fn an_ipv4_and_an_ipv6_address_go_as_ipv6() {
    let h = hdr(v4([1, 2, 3, 4], 1), v6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1], 2));
    let mapped = hdr(v6([0, 0, 0, 0, 0, 0xffff, 0x0102, 0x0304], 1), h.dst);
    assert_eq!(encoded_v1(&h), b"PROXY TCP6 ::ffff:1.2.3.4 2001:db8::1 1 2\r\n");
    for bytes in [encoded_v1(&h), encoded_v2(&h)] {
        assert_eq!(parse(&bytes).unwrap().unwrap(), (ProxyInfo::Proxied(mapped), bytes.len()));
    }
}

#[test]
fn encoder_output_matches_spec_bytes() {
    let h = hdr(v4([192, 168, 0, 1], 56324), v4([192, 168, 0, 11], 443));
    assert_eq!(
        encoded_v1(&h),
        b"PROXY TCP4 192.168.0.1 192.168.0.11 56324 443\r\n"
    );
    let v2 = encoded_v2(&h);
    assert_eq!(&v2[..12], &V2_SIG);
    assert_eq!(v2[12], 0x21);
    assert_eq!(v2[13], 0x11);
    assert_eq!(&v2[14..16], &[0, 12]);
    assert_eq!(&v2[16..20], &[192, 168, 0, 1]);
    assert_eq!(&v2[20..24], &[192, 168, 0, 11]);
    assert_eq!(&v2[24..26], &56324u16.to_be_bytes());
    assert_eq!(&v2[26..28], &443u16.to_be_bytes());
}

// ---------------------------------------------------------------- v1: IPv6 text forms

#[test]
fn v1_tcp6_accepts_dotted_ipv4_tail_but_not_leading_zeros() {
    // Dotted IPv4 tail is what std prints for IPv4-mapped addresses; inet_pton accepts it too.
    let (info, _) = parse(b"PROXY TCP6 ::ffff:1.2.3.4 ::1 1 2\r\n")
        .unwrap()
        .unwrap();
    assert_eq!(
        info,
        proxied(
            SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from([0, 0, 0, 0, 0, 0xffff, 0x0102, 0x0304]),
                1,
                0,
                0
            )),
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 2, 0, 0)),
        )
    );
    assert_eq!(
        parse(b"PROXY TCP6 ::ffff:01.2.3.4 ::1 1 2\r\n"),
        Err(ProxyError::MalformedV1)
    );
}

#[test]
fn v1_tcp6_rejects_groups_wider_than_four_hex_digits() {
    assert_eq!(
        parse(b"PROXY TCP6 00001::1 ::1 1 2\r\n"),
        Err(ProxyError::MalformedV1)
    );
    // Partial form is refused as soon as the bad group is complete.
    assert!(matches!(
        parse(b"PROXY TCP6 00001:"),
        Err(ProxyError::MalformedV1)
    ));
    assert!(matches!(
        parse(b"PROXY TCP6 1:2:3:4:5:6:7:8:9 "),
        Err(ProxyError::MalformedV1)
    ));
}

#[test]
fn v1_unknown_partial_with_cr_waits() {
    assert_eq!(parse(b"PROXY UNKNOWN\r"), Ok(None));
    assert_eq!(parse(b"PROXY UNKNOWN \xff\r"), Ok(None));
}

/// The fields of `header`, which must be valid as a whole.
fn fields(header: &[u8]) -> Tlvs {
    assert_eq!(parse(header).unwrap().unwrap().1, header.len());
    fields_of(header)
}

#[test]
fn fields_are_found_by_their_type() {
    let ssl = [&[7, 0, 0, 0, 0][..], &tlv(kind::SSL_VERSION, b"TLSv1.3"), &tlv(kind::SSL_CN, b"ann")].concat();
    let fields_sent = [tlv(kind::NOOP, b"xx"), tlv(kind::AUTHORITY, b"a.test"), tlv(kind::SSL, &ssl), tlv(0xE1, b""), tlv(0xE1, b"second")];
    let body = [v2_inet_body([10, 0, 0, 1], [10, 0, 0, 2], 1, 2), fields_sent.concat()].concat();
    let got = fields(&v2_raw(0x21, 0x11, &body));
    assert_eq!(got.get(kind::AUTHORITY), Some(&b"a.test"[..]));
    assert_eq!(got.get(kind::SSL), Some(&ssl[..]));
    assert_eq!(got.get(kind::SSL_VERSION), Some(&b"TLSv1.3"[..]), "inside of the field on TLS");
    assert_eq!(got.get(kind::SSL_CN), Some(&b"ann"[..]));
    assert_eq!(got.get(kind::SSL_CIPHER), None);
    assert_eq!(got.get(0xE1), Some(&b""[..]), "the first of two");
    assert_eq!(got.get(kind::ALPN), None);
}

/// The value of a TLS field that is cut short, or whose own fields do not fit.
#[test]
fn a_broken_field_on_tls_has_no_fields() {
    for ssl in [&b""[..], &[7, 0, 0], &[7, 0, 0, 0, 0, kind::SSL_CN], &[7, 0, 0, 0, 0, kind::SSL_CN, 0, 9, b'a']] {
        let body = [v2_inet_body([1; 4], [2; 4], 1, 2), tlv(kind::SSL, ssl)].concat();
        let got = fields(&v2_raw(0x21, 0x11, &body));
        assert_eq!((got.get(kind::SSL), got.get(kind::SSL_CN)), (Some(ssl), None));
    }
}

#[test]
fn what_stands_in_a_header_without_addresses_counts_if_it_makes_sense() {
    let good = v2_raw(0x20, 0x00, &tlv(kind::AUTHORITY, b"a.test"));
    assert_eq!(fields(&good).get(kind::AUTHORITY), Some(&b"a.test"[..]));
    let junk = v2_raw(0x20, 0x00, &[kind::AUTHORITY, 0xFF, 0xFF, 1]);
    assert_eq!(fields(&junk), Tlvs::default());
    assert_eq!(fields(b"PROXY UNKNOWN\r\n"), Tlvs::default());
}

#[test]
fn a_wrong_checksum_is_refused() {
    let h = hdr(v4([10, 0, 0, 1], 1), v4([10, 0, 0, 2], 2));
    let mut v2 = V2::to(Some(&h));
    v2.checksum();
    assert!(v2.field(kind::AUTHORITY, b"a.test"));
    let good = v2.done();
    assert_eq!(parse(&good).unwrap().unwrap(), (ProxyInfo::Proxied(h), good.len()));
    assert_eq!(fields(&good).get(kind::AUTHORITY), Some(&b"a.test"[..]));
    // One bit anywhere behind the lengths: an address, the checksum itself, a name.
    for at in [16, 32, good.len() - 1] {
        let mut bad = good.clone();
        bad[at] ^= 1;
        assert_eq!(parse(&bad), Err(ProxyError::WrongChecksum), "byte {at}");
    }
    let short = [v2_inet_body([1; 4], [2; 4], 1, 2), tlv(kind::CRC32C, b"abc")].concat();
    assert_eq!(parse(&v2_raw(0x21, 0x11, &short)), Err(ProxyError::MalformedTlv));
}

/// From the specification of CRC-32C (RFC 3720, B.4): 32 bytes of zeros.
#[test]
fn the_checksum_is_crc32c() {
    assert_eq!(uniproxy_acl::conv::crc32c(&[0; 32]), 0x8A91_36AA);
}

#[test]
fn a_field_for_which_there_is_no_room_is_left_out() {
    let mut v2 = V2::to(Some(&hdr(v4([1; 4], 1), v4([2; 4], 2))));
    assert!(!v2.field(0xE1, &vec![b'x'; MAX_V2_HEADER]));
    assert!(!v2.field(0xE1, &vec![b'x'; 70_000]), "nor is its length cut");
    assert!(v2.field(0xE2, b"short"));
    let bytes = v2.done();
    let got = fields(&bytes);
    assert_eq!((got.get(0xE1), got.get(0xE2)), (None, Some(&b"short"[..])));
}

/// A server that reads only the result of the check must not take a client without a certificate
/// for a verified one.
#[test]
fn the_field_on_tls_says_who_was_verified() {
    let of = |ssl: Ssl| {
        let mut v2 = V2::to(None);
        v2.ssl(ssl, &[(kind::SSL_CN, b"ann")]);
        fields(&v2.done()).get(kind::SSL).unwrap()[..5].to_vec()
    };
    assert_eq!(of(Ssl { used: true, cert: Some(Shown::Now), fault: 0 }), [7, 0, 0, 0, 0]);
    assert_eq!(of(Ssl { used: true, cert: Some(Shown::Before), fault: 0 }), [5, 0, 0, 0, 0]);
    assert_eq!(of(Ssl { used: true, cert: Some(Shown::Now), fault: 10 }), [7, 0, 0, 0, 10], "it has expired, and was let pass");
    assert_eq!(of(Ssl { used: true, cert: None, fault: 0 }), [1, 0, 0, 0, 1]);
    assert_eq!(of(Ssl { used: false, cert: None, fault: 0 }), [0, 0, 0, 0, 1]);
}
