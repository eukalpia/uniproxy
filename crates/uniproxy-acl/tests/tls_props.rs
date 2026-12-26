//! Property tests for the TLS ClientHello and RDP cookie parsers: no panics on arbitrary input,
//! round trips for well-formed input, and the prefix rule (a prefix of a frame is partial, or
//! it decodes to the same result as the whole frame).

use crate::tls_common;

use proptest::prelude::*;
use tls_common::*;
use uniproxy_acl::rdp;
use uniproxy_acl::tls::{self, ClientHello};
use uniproxy_acl::wire::Parse;

fn summary(p: &Parse<ClientHello<'_>>) -> Option<(u16, Option<Vec<u8>>)> {
    match p {
        Parse::Complete(ch) => Some((ch.legacy_version, ch.sni.as_deref().map(<[u8]>::to_vec))),
        _ => None,
    }
}

fn host_name() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(
        prop::sample::select(b"abcdefghijklmnopqrstuvwxyz0123456789-.".to_vec()),
        1..120,
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Arbitrary bytes never panic, in either parser.
    #[test]
    fn arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..700)) {
        let _ = tls::client_hello(&data);
        let _ = tls::handshake_type(&data);
        let _ = rdp::cookie(&data);
    }

    /// Arbitrary bytes that start like a handshake record never panic either.
    #[test]
    fn handshake_shaped_bytes_never_panic(
        version in prop::sample::select(vec![0x0300u16, 0x0301, 0x0302, 0x0303, 0x0304, 0x0200]),
        mut rest in proptest::collection::vec(any::<u8>(), 0..700),
    ) {
        let mut data = vec![0x16];
        data.extend_from_slice(&version.to_be_bytes());
        data.append(&mut rest);
        let _ = tls::client_hello(&data);
        let _ = tls::handshake_type(&data);
    }

    /// A built hello reads back its legacy version and host name.
    #[test]
    fn built_hellos_round_trip(
        version in prop::sample::select(vec![0x0300u16, 0x0301, 0x0302, 0x0303]),
        name in host_name(),
        session in proptest::collection::vec(any::<u8>(), 0..=32),
    ) {
        let block = extensions_block(&[sni_extension(&name)]);
        let body = client_hello_body(version, &session, &[0x13, 0x01], Some(&block));
        let rec = handshake_record(0x0301, 1, &body);
        let parsed = tls::client_hello(&rec);
        prop_assert_eq!(summary(&parsed), Some((version, Some(name))));
    }

    /// Every proper prefix of a built hello is partial: a match is never made on a cut record.
    #[test]
    fn proper_prefixes_of_built_hellos_are_partial(name in host_name()) {
        let block = extensions_block(&[sni_extension(&name)]);
        let body = client_hello_body(0x0303, &[], &[0x13, 0x01, 0xc0, 0x2f], Some(&block));
        let rec = handshake_record(0x0303, 1, &body);
        for k in 0..rec.len() {
            prop_assert!(matches!(tls::client_hello(&rec[..k]), Parse::Partial), "prefix {}", k);
        }
        prop_assert!(matches!(tls::client_hello(&rec), Parse::Complete(_)));
    }

    /// Changing one byte of a valid hello never panics, and a prefix of the mutated frame
    /// never decides something the whole frame does not.
    #[test]
    fn single_byte_mutations_stay_consistent(name in host_name(), pos in any::<prop::sample::Index>(), byte in any::<u8>()) {
        let block = extensions_block(&[sni_extension(&name)]);
        let body = client_hello_body(0x0303, &[], &[0x13, 0x01, 0xc0, 0x2f], Some(&block));
        let mut rec = handshake_record(0x0303, 1, &body);
        let at = pos.index(rec.len());
        rec[at] = byte;
        let whole = tls::client_hello(&rec);
        for k in 0..rec.len() {
            let prefix = tls::client_hello(&rec[..k]);
            match (&prefix, &whole) {
                (Parse::Partial, _) => {}
                (Parse::Invalid, w) => prop_assert!(matches!(w, Parse::Invalid), "prefix {} invalid but whole is not", k),
                (Parse::Complete(_), _) => prop_assert_eq!(summary(&prefix), summary(&whole), "prefix {}", k),
            }
        }
    }

    /// The RDP cookie of a built request is read back, and its prefixes are partial.
    #[test]
    fn rdp_cookies_round_trip_and_prefixes_are_partial(
        name in "[A-Za-z][A-Za-z0-9_]{0,15}",
        value in "[A-Za-z0-9._-]{0,40}",
    ) {
        let line = format!("Cookie: {name}={value}\r\n");
        let frame = rdp_request(line.as_bytes());
        match rdp::cookie(&frame) {
            Parse::Complete(c) => {
                prop_assert_eq!(c.name, name.as_bytes());
                prop_assert_eq!(c.value, value.as_bytes());
            }
            other => prop_assert!(false, "expected a cookie, got {:?}", other),
        }
        for k in 0..frame.len() {
            prop_assert!(matches!(rdp::cookie(&frame[..k]), Parse::Partial), "prefix {}", k);
        }
    }
}
