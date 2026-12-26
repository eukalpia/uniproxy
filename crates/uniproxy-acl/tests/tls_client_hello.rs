//! TLS ClientHello parsing (`uniproxy_acl::tls`): real captures, truncation, malformed input,
//! and the TLS 1.0-1.3 versions.
//!
//! The three captures were taken on the development machine with the local `openssl`
//! (LibreSSL 3.3.6): `openssl s_client -servername example.test` with `-tls1`, `-tls1_2` and
//! `-tls1_3`, connected to a `nc -l` that wrote the first bytes the client sent. The SNI is
//! `example.test`. The TLS 1.3 hello carries `supported_versions` = 0x0304 and the legacy
//! version 0x0303, as RFC 8446 section 4.1.2 requires.

use crate::tls_common;

use tls_common::*;
use uniproxy_acl::tls::{self, ClientHello};
use uniproxy_acl::wire::Parse;

/// `openssl s_client -tls1`: record and hello version 0x0301, 136-byte handshake.
const CH_TLS10: &str = "1603010088010000840301de09cf37927712b823195f5068308df321a82f92230560ae6923778ab669aafb00002ec014c00a0039ff850088008100350084c013c00900330045002f0041c011c00700050004c012c0080016000a00ff0100002d00000011000f00000c6578616d706c652e74657374000b00020100000a000a0008001d00170018001900230000";

/// `openssl s_client -tls1_2`: record 0x0303 in this build, hello 0x0303.
const CH_TLS12: &str = "16030300d2010000ce03034f05e978eefb387bfd64850a0e5a52f165b9bfd91a78795c921c2b3e35e27a5800005ccca9cca8ccaac030c02cc028c024c014c00a009f006b0039ff8500c400880081009d003d003500c00084c02fc02bc027c023c013c009009e0067003300be0045009c003c002f00ba0041c011c00700050004c012c0080016000a00ff0100004900000011000f00000c6578616d706c652e74657374000b00020100000a000a0008001d00170018001900230000000d0018001608060601060308050501050308040401040302010203";

/// `openssl s_client -tls1_3`: hello 0x0303 plus a supported_versions extension with 0x0304.
const CH_TLS13: &str = "16030300cb010000c70303b73c5506a2ea25e7ce4740d5374110bd8656159d2b6d2a55a49d6d07c45a7c6d2090aaf1c683ddceeb657e8145038e80df0d88950eecb23b0a839bd90860714a7e000813031302130100ff01000076002b0003020304003300260024001d00202faa83b4334be7550a2d23ccc42cf9102a54b6d0cac9f0dc59b62baf182bbe2d00000011000f00000c6578616d706c652e74657374000b00020100000a000a0008001d00170018001900230000000d00140012080606010603080505010503080404010403";

fn captures() -> [(&'static str, Vec<u8>); 3] {
    [
        ("tls1.0", unhex(CH_TLS10)),
        ("tls1.2", unhex(CH_TLS12)),
        ("tls1.3", unhex(CH_TLS13)),
    ]
}

fn complete(p: Parse<ClientHello<'_>>) -> (u16, Option<Vec<u8>>) {
    match p {
        Parse::Complete(ch) => (ch.legacy_version, ch.sni.map(|s| s.to_vec())),
        other => panic!("expected a complete hello, got {other:?}"),
    }
}

fn is_invalid(buf: &[u8]) -> bool {
    matches!(tls::client_hello(buf), Parse::Invalid)
}

// --- Real captures ---------------------------------------------------------------------------

#[test]
fn real_captures_give_the_version_and_sni() {
    let [(_, ch10), (_, ch12), (_, ch13)] = captures();
    assert_eq!(
        complete(tls::client_hello(&ch10)),
        (0x0301, Some(b"example.test".to_vec()))
    );
    assert_eq!(
        complete(tls::client_hello(&ch12)),
        (0x0303, Some(b"example.test".to_vec()))
    );
    assert_eq!(
        complete(tls::client_hello(&ch13)),
        (0x0303, Some(b"example.test".to_vec()))
    );
}

#[test]
fn real_captures_are_handshake_client_hellos() {
    for (name, bytes) in captures() {
        assert_eq!(tls::handshake_type(&bytes), Parse::Complete(1), "{name}");
    }
}

#[test]
fn every_proper_prefix_of_a_real_hello_is_partial() {
    for (name, bytes) in captures() {
        for k in 0..bytes.len() {
            assert!(
                matches!(tls::client_hello(&bytes[..k]), Parse::Partial),
                "{name}: prefix of {k} bytes"
            );
            assert!(
                matches!(tls::handshake_type(&bytes[..k]), Parse::Partial),
                "{name}: handshake_type on {k} bytes"
            );
        }
    }
}

#[test]
fn bytes_after_the_record_are_ignored() {
    let mut bytes = unhex(CH_TLS12);
    bytes.extend_from_slice(b"\x17\x03\x03trailing application data");
    assert_eq!(
        complete(tls::client_hello(&bytes)),
        (0x0303, Some(b"example.test".to_vec()))
    );
}

// --- Versions --------------------------------------------------------------------------------

#[test]
fn ssl3_and_tls10_to_tls13_legacy_versions_are_accepted() {
    for version in [0x0300u16, 0x0301, 0x0302, 0x0303] {
        let body = client_hello_body(version, &[], &[0x00, 0x2f], None);
        let rec = handshake_record(0x0301, 1, &body);
        assert_eq!(
            complete(tls::client_hello(&rec)),
            (version, None),
            "{version:#06x}"
        );
    }
}

#[test]
fn tls13_hello_with_supported_versions_is_accepted() {
    let sv = supported_versions_extension(&[0x0304, 0x0303]);
    let block = extensions_block(&[sni_extension(b"tls13.test"), sv]);
    let body = client_hello_body(0x0303, &[7u8; 32], &[0x13, 0x01], Some(&block));
    let rec = handshake_record(0x0301, 1, &body);
    assert_eq!(
        complete(tls::client_hello(&rec)),
        (0x0303, Some(b"tls13.test".to_vec()))
    );
}

#[test]
fn legacy_version_0x0304_is_malformed() {
    // RFC 8446 section 4.1.2: a TLS 1.3 client still sends 0x0303 as legacy_version.
    let body = client_hello_body(0x0304, &[], &[0x13, 0x01], None);
    assert!(is_invalid(&handshake_record(0x0301, 1, &body)));
}

#[test]
fn unknown_legacy_versions_are_malformed() {
    for version in [0x0200u16, 0x0305, 0xffff] {
        let body = client_hello_body(version, &[], &[0x00, 0x2f], None);
        assert!(
            is_invalid(&handshake_record(0x0301, 1, &body)),
            "{version:#06x}"
        );
    }
}

// --- SNI -------------------------------------------------------------------------------------

#[test]
fn hello_without_extensions_has_no_sni() {
    let body = client_hello_body(0x0302, &[], &[0x00, 0x2f], None);
    assert_eq!(
        complete(tls::client_hello(&handshake_record(0x0301, 1, &body))),
        (0x0302, None)
    );
}

#[test]
fn hello_with_other_extensions_only_has_no_sni() {
    let block = extensions_block(&[supported_versions_extension(&[0x0304])]);
    let body = client_hello_body(0x0303, &[], &[0x13, 0x01], Some(&block));
    assert_eq!(
        complete(tls::client_hello(&handshake_record(0x0301, 1, &body))),
        (0x0303, None)
    );
}

#[test]
fn server_name_of_other_types_is_skipped() {
    // name_type 1 is not host_name: the list is well formed, but there is no host name.
    let data = vec![0, 4, 1, 0, 1, b'x'];
    let block = extensions_block(&[(0, data)]);
    let body = client_hello_body(0x0303, &[], &[0x13, 0x01], Some(&block));
    assert_eq!(
        complete(tls::client_hello(&handshake_record(0x0301, 1, &body))),
        (0x0303, None)
    );
}

#[test]
fn long_host_name_is_read_in_full() {
    let long = vec![b'a'; 250];
    let rec = client_hello(Some(&long));
    assert_eq!(complete(tls::client_hello(&rec)), (0x0303, Some(long)));
}

// --- Malformed hellos: no panic, no match ----------------------------------------------------

#[test]
fn wrong_content_type_is_malformed() {
    let mut rec = unhex(CH_TLS12);
    rec[0] = 0x17; // application data
    assert!(is_invalid(&rec));
    assert!(matches!(tls::handshake_type(&rec), Parse::Invalid));
}

#[test]
fn ssl2_record_version_is_malformed() {
    let mut rec = unhex(CH_TLS12);
    rec[1] = 0x02; // record major version 2
    assert!(matches!(tls::handshake_type(&rec), Parse::Invalid));
    assert!(is_invalid(&rec));
}

#[test]
fn server_hello_is_not_a_client_hello() {
    let body = client_hello_body(0x0303, &[], &[0x13, 0x01], None);
    let rec = handshake_record(0x0303, 2, &body);
    assert!(is_invalid(&rec));
    assert_eq!(tls::handshake_type(&rec), Parse::Complete(2));
}

#[test]
fn zero_record_length_is_malformed() {
    assert!(is_invalid(&[0x16, 0x03, 0x01, 0x00, 0x00]));
}

#[test]
fn oversized_record_is_rejected_from_its_header_alone() {
    // 16385 bytes is over 2^14: rejected before any body byte is needed.
    assert!(is_invalid(&[0x16, 0x03, 0x01, 0x40, 0x01]));
}

#[test]
fn handshake_length_must_match_the_record() {
    let body = client_hello_body(0x0303, &[], &[0x13, 0x01], None);
    let mut rec = handshake_record(0x0303, 1, &body);
    rec[8] = rec[8].wrapping_add(1); // handshake length low byte, one more than the body
    // Waiting for a continuation handshake record: partial on its own, invalid if followed by junk.
    assert!(matches!(tls::client_hello(&rec), Parse::Partial));
    rec.push(0x17); // application data record instead of continuation handshake record
    assert!(is_invalid(&rec));
    let mut rec = handshake_record(0x0303, 1, &body);
    rec.push(0); // extra byte inside the record, after the message
    let len = (rec.len() - 5) as u16;
    rec[3..5].copy_from_slice(&len.to_be_bytes());
    assert!(is_invalid(&rec));
}

#[test]
fn session_id_longer_than_32_is_malformed() {
    let body = client_hello_body(0x0303, &[1u8; 33], &[0x13, 0x01], None);
    assert!(is_invalid(&handshake_record(0x0303, 1, &body)));
}

#[test]
fn cipher_suite_list_must_be_non_empty_and_even() {
    let odd = client_hello_body(0x0303, &[], &[0x13, 0x01, 0x13], None);
    assert!(is_invalid(&handshake_record(0x0303, 1, &odd)));
    // Cipher suites of length zero (RFC 8446 section 4.1.2: <2..2^16-2>).
    let mut empty = vec![0x03, 0x03];
    empty.extend_from_slice(&[0x5a; 32]); // random
    empty.push(0); // session id length
    empty.extend_from_slice(&[0, 0]); // cipher_suites length 0
    empty.extend_from_slice(&[1, 0]); // compression: null
    assert!(is_invalid(&handshake_record(0x0303, 1, &empty)));
}

#[test]
fn compression_methods_must_be_non_empty() {
    let mut body = client_hello_body(0x0303, &[], &[0x13, 0x01], None);
    let comp_at = 2 + 32 + 1 + 2 + 2;
    body[comp_at] = 0; // compression length zero, the following byte is read as data
    body.truncate(comp_at + 1);
    assert!(is_invalid(&handshake_record(0x0303, 1, &body)));
}

#[test]
fn extension_block_length_must_match_the_remaining_bytes() {
    let block = extensions_block(&[sni_extension(b"a.test")]);
    let mut body = client_hello_body(0x0303, &[], &[0x13, 0x01], None);
    body.extend_from_slice(&block);
    body.push(0); // trailing byte after the extension block
    assert!(is_invalid(&handshake_record(0x0303, 1, &body)));
    let mut body = client_hello_body(0x0303, &[], &[0x13, 0x01], None);
    body.extend_from_slice(&[0, 9, 0, 0, 0, 1]); // block claims 9 bytes, has 4
    assert!(is_invalid(&handshake_record(0x0303, 1, &body)));
}

#[test]
fn extension_longer_than_its_block_is_malformed() {
    let mut block = extensions_block(&[(0x1234, vec![1, 2, 3])]);
    block[5] = 9; // extension length low byte: 9, but only 3 bytes follow in the block
    let body = client_hello_body(0x0303, &[], &[0x13, 0x01], Some(&block));
    assert!(is_invalid(&handshake_record(0x0303, 1, &body)));
}

#[test]
fn server_name_list_length_must_match() {
    let (t, mut data) = sni_extension(b"a.test");
    data[1] = data[1].wrapping_add(1);
    let block = extensions_block(&[(t, data)]);
    let body = client_hello_body(0x0303, &[], &[0x13, 0x01], Some(&block));
    assert!(is_invalid(&handshake_record(0x0303, 1, &body)));
}

#[test]
fn empty_host_name_is_malformed() {
    let (t, data) = sni_extension(b"");
    let block = extensions_block(&[(t, data)]);
    let body = client_hello_body(0x0303, &[], &[0x13, 0x01], Some(&block));
    assert!(is_invalid(&handshake_record(0x0303, 1, &body)));
}

#[test]
fn non_ascii_host_name_is_malformed() {
    let (t, data) = sni_extension(&[b'h', 0xff, b't']);
    let block = extensions_block(&[(t, data)]);
    let body = client_hello_body(0x0303, &[], &[0x13, 0x01], Some(&block));
    assert!(is_invalid(&handshake_record(0x0303, 1, &body)));
}

/// The host name ends up in headers and logs (`ssl_fc_sni` in a rule), so a control byte or a
/// space in it must not get through: it would split the line it is written to.
#[test]
fn control_or_space_in_host_name_is_malformed() {
    for bad in [&b"h\r\nX: y"[..], b"h\x00t", b"h t", b"h\x7f"] {
        let (t, data) = sni_extension(bad);
        let block = extensions_block(&[(t, data)]);
        let body = client_hello_body(0x0303, &[], &[0x13, 0x01], Some(&block));
        assert!(is_invalid(&handshake_record(0x0303, 1, &body)), "{bad:?}");
    }
}

#[test]
fn an_extension_that_comes_twice_is_malformed() {
    let list16 = |id: u16, ids: [u8; 2]| (id, vec![0, 2, ids[0], ids[1]]);
    let alpn = |name: &[u8]| (16, [&[0, name.len() as u8 + 1, name.len() as u8][..], name].concat());
    let share = |group: u8| (51, vec![0, 5, 0, group, 0, 1, 7]);
    let once = [
        alpn(b"h2"),
        list16(10, [0, 29]),
        list16(13, [4, 3]),
        share(29),
        (11, vec![1, 0]),
        supported_versions_extension(&[0x0304]),
        (35, vec![1, 2, 3]),
    ];
    let again = [
        alpn(b"http/1.1"),
        list16(10, [0, 23]),
        list16(13, [8, 4]),
        share(23),
        (11, vec![1, 1]),
        supported_versions_extension(&[0x0303]),
        (35, vec![]),
    ];
    let record = |exts: &[(u16, Vec<u8>)]| handshake_record(0x0301, 1, &client_hello_body(0x0303, &[], &[0x13, 0x01], Some(&extensions_block(exts))));
    assert!(!is_invalid(&record(&once)));
    for one in &again {
        assert!(is_invalid(&record(&[&once[..], std::slice::from_ref(one)].concat())), "{one:?}");
    }
    // Also one that nobody reads here, wherever the two stand and however many are around them.
    let others = |n: u16| (0..n).map(|i| (0x1000 + i, vec![])).collect::<Vec<_>>();
    for n in [1, 5, 16, 17, 100, 1000] {
        assert!(!is_invalid(&record(&[&once[..], &others(n)].concat())), "{n} that differ");
        for same in [0x1000, 0x1000 + n / 2, 0x1000 + n - 1] {
            assert!(is_invalid(&record(&[&others(n)[..], &[(same, vec![7])], &once].concat())), "{same:x} of {n}");
        }
    }
    // A list that does not fit is no list, and the rest of the hello is as good as before.
    let bad = record(&[(13, vec![0, 9, 4, 3]), alpn(b"h2")]);
    let Parse::Complete(bad) = tls::client_hello(&bad) else { panic!("complete") };
    assert!(bad.sigalgs.is_none() && bad.alpn.is_some());
}

#[test]
fn duplicate_server_name_is_malformed() {
    let block = extensions_block(&[sni_extension(b"a.test"), sni_extension(b"b.test")]);
    let body = client_hello_body(0x0303, &[], &[0x13, 0x01], Some(&block));
    assert!(is_invalid(&handshake_record(0x0303, 1, &body)));
}

#[test]
fn truncated_real_hello_with_a_complete_record_header_is_partial_not_a_match() {
    // The record says 136 bytes, only 40 are here: partial, never a match.
    let bytes = unhex(CH_TLS10);
    assert!(matches!(tls::client_hello(&bytes[..40]), Parse::Partial));
}

#[test]
fn builder_output_round_trips() {
    let rec = client_hello(Some(b"round.trip.test"));
    assert_eq!(
        complete(tls::client_hello(&rec)),
        (0x0303, Some(b"round.trip.test".to_vec()))
    );
    let rec = client_hello(None);
    assert_eq!(complete(tls::client_hello(&rec)), (0x0303, None));
}

#[test]
fn multi_record_client_hello_reassembles_across_handshake_records() {
    // Split a real TLS 1.3 ClientHello handshake payload across multiple TLS records,
    // including splitting right inside the 4-byte handshake header and inside SNI.
    let single = unhex(CH_TLS13);
    let payload = &single[5..];
    let mut split = Vec::new();
    for chunk in [
        &payload[..2],
        &payload[2..20],
        &payload[20..payload.len() - 10],
        &payload[payload.len() - 10..],
    ] {
        split.extend_from_slice(&[0x16, 0x03, 0x03]);
        split.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        split.extend_from_slice(chunk);
    }
    assert_eq!(
        complete(tls::client_hello(&split)),
        (0x0303, Some(b"example.test".to_vec()))
    );
    assert_eq!(tls::handshake_type(&split), Parse::Complete(1));
    // Every strict prefix of a valid multi-record ClientHello is Partial.
    for k in 0..split.len() {
        assert!(
            matches!(tls::client_hello(&split[..k]), Parse::Partial),
            "prefix {k} of {} should be Partial",
            split.len()
        );
    }
    // A non-handshake second record is rejected as Invalid.
    let mut bad_next = Vec::new();
    bad_next.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 0x10]);
    bad_next.extend_from_slice(&payload[..16]);
    bad_next.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x01, 0x00]);
    assert!(is_invalid(&bad_next));
    assert!(matches!(tls::handshake_type(&bad_next), Parse::Invalid));
}
