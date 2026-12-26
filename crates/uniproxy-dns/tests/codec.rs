//! Message codec: byte-exact queries and decoding of captured responses.

use crate::common;

use std::net::{Ipv4Addr, Ipv6Addr};

use common::captured::{self, hex};
use uniproxy_dns::wire::{self, DecodeError, Message, RData, encode_query};
use uniproxy_dns::{Name, Rng, SplitMix64};

#[test]
fn query_for_www_example_com_a_is_byte_exact() {
    let name = Name::parse("www.example.com").unwrap();
    let got = encode_query(0x1234, &name, 1, 512);
    let want = hex("123401000001000000000001\
         03777777076578616d706c6503636f6d00\
         00010001\
         0000290200000000000000");
    assert_eq!(got, want);
}

#[test]
fn query_announces_payload_size_in_opt_class() {
    let name = Name::parse("_xmpp-server._tcp.example.com").unwrap();
    let got = encode_query(0xbeef, &name, 33, 4096);
    // OPT record is the last 11 bytes: name 00, type 0029, class 4096 = 0x1000.
    assert_eq!(
        &got[got.len() - 11..],
        hex("0000291000000000000000").as_slice()
    );
    let msg = Message::decode(&got).unwrap();
    assert_eq!(msg.questions[0].qtype, 33);
    assert_eq!(msg.additional[0].class, 4096);
    assert!(matches!(msg.additional[0].data, RData::Opt(_)));
}

#[test]
fn query_has_recursion_desired_and_one_question() {
    let name = Name::parse("example.com").unwrap();
    let got = encode_query(7, &name, 28, 512);
    let msg = Message::decode(&got).unwrap();
    assert!(msg.header.recursion_desired);
    assert!(!msg.header.response);
    assert_eq!((msg.header.qdcount, msg.header.arcount), (1, 1));
}

#[test]
fn decodes_captured_a_response() {
    let msg = Message::decode(&hex(captured::A_EXAMPLE)).unwrap();
    assert!(msg.header.response);
    assert_eq!(msg.header.rcode, 0);
    assert_eq!(msg.questions[0].name.to_string(), "example.com");
    assert_eq!(msg.answers.len(), 2);
    assert_eq!(msg.answers[0].name.to_string(), "example.com");
    assert_eq!(
        msg.answers[0].data,
        RData::A(Ipv4Addr::new(104, 20, 23, 154))
    );
    assert_eq!(
        msg.answers[1].data,
        RData::A(Ipv4Addr::new(172, 66, 147, 243))
    );
    assert_eq!(msg.answers[0].ttl, 116);
    assert_eq!(msg.additional.len(), 1, "OPT only");
}

#[test]
fn decodes_captured_aaaa_response() {
    let msg = Message::decode(&hex(captured::AAAA_EXAMPLE)).unwrap();
    let want = Ipv6Addr::new(0x2606, 0x4700, 0x10, 0, 0, 0, 0x6814, 0x179a);
    assert_eq!(msg.answers[0].data, RData::Aaaa(want));
    assert_eq!(msg.answers.len(), 2);
}

#[test]
fn decodes_captured_cname_then_a() {
    let msg = Message::decode(&hex(captured::CNAME_WWW_GITHUB)).unwrap();
    assert_eq!(msg.answers.len(), 2);
    assert_eq!(msg.answers[0].name.to_string(), "www.github.com");
    assert_eq!(
        msg.answers[0].data,
        RData::Cname(Name::parse("github.com").unwrap())
    );
    assert_eq!(msg.answers[1].name.to_string(), "github.com");
    assert_eq!(
        msg.answers[1].data,
        RData::A(Ipv4Addr::new(140, 82, 121, 3))
    );
}

#[test]
fn decodes_captured_srv_with_compressed_targets() {
    let msg = Message::decode(&hex(captured::SRV_JITSI)).unwrap();
    assert_eq!(msg.answers.len(), 5);
    let mut targets: Vec<String> = msg
        .answers
        .iter()
        .map(|r| match &r.data {
            RData::Srv { port, target, .. } => {
                assert_eq!(*port, 5269);
                target.to_string()
            }
            other => panic!("not SRV: {other:?}"),
        })
        .collect();
    targets.sort();
    assert_eq!(
        targets,
        [
            "xmpp-server.l.google.com",
            "xmpp-server1.l.google.com",
            "xmpp-server2.l.google.com",
            "xmpp-server3.l.google.com",
            "xmpp-server4.l.google.com",
        ]
    );
}

#[test]
fn decodes_captured_nxdomain_with_soa_in_authority() {
    let msg = Message::decode(&hex(captured::NXDOMAIN)).unwrap();
    assert_eq!(msg.header.rcode, 3);
    assert_eq!(
        msg.questions[0].name.to_string(),
        "uniproxy-nx-test.invalid"
    );
    assert_eq!(msg.answers.len(), 0);
    assert_eq!(msg.authority.len(), 1);
    assert_eq!(
        msg.authority[0].name.to_string(),
        "",
        "SOA owner is the root"
    );
    assert!(
        matches!(&msg.authority[0].data, RData::Soa(primary) if primary.to_string() == "a.root-servers.net"),
        "the primary server of the zone: {:?}",
        msg.authority[0].data
    );
}

#[test]
fn truncated_response_passes_question_check_but_full_decode_fails() {
    // Captured A response with the TC bit set and the answers cut off, as a
    // server does when the answer does not fit the payload size.
    let mut bytes = hex(captured::A_EXAMPLE);
    bytes[2] |= 0x02;
    bytes.truncate(29);
    let (header, questions) = Message::decode_questions(&bytes).unwrap();
    assert!(header.truncated);
    assert_eq!(questions[0].name.to_string(), "example.com");
    assert_eq!(Message::decode(&bytes), Err(DecodeError::Truncated));
}

#[test]
fn pointer_loop_between_labels_is_rejected() {
    // Question name: label "a", then a pointer back to that label. The name
    // would grow forever, so decoding must stop with an error.
    let mut msg = vec![0u8; 12];
    msg[5] = 1; // qdcount = 1
    msg.extend_from_slice(&[1, b'a', 0xc0, 0x0c]);
    msg.extend_from_slice(&[0, 1, 0, 1]);
    let err = Message::decode(&msg).unwrap_err();
    assert!(
        matches!(err, DecodeError::PointerLoop | DecodeError::NameTooLong),
        "{err:?}"
    );
}

#[test]
fn forward_or_self_pointer_is_rejected() {
    let mut msg = vec![0u8; 12];
    msg[5] = 1;
    msg.extend_from_slice(&[0xc0, 0x0c]); // points at itself
    msg.extend_from_slice(&[0, 1, 0, 1]);
    assert_eq!(Message::decode(&msg), Err(DecodeError::BadPointer));
}

/// Message with a chain of `jumps` backward compression pointers. The chain
/// lives in the RDATA of a record of unknown type (kept raw, never followed),
/// and the next record's owner name starts the walk. Every pointer points to
/// an earlier byte, so only the jump counter can stop the walk.
fn pointer_chain(jumps: usize) -> Vec<u8> {
    let mut msg = vec![0u8; 12];
    msg[5] = 1; // qdcount
    msg[7] = 2; // ancount
    msg.extend_from_slice(&[0, 0, 1, 0, 1]); // question: root, A, IN
    let rr1 = msg.len() as u16;
    msg.push(0); // owner: root
    msg.extend_from_slice(&[0, 99, 0, 1, 0, 0, 0, 0]); // type 99, class IN, ttl 0
    msg.extend_from_slice(&((2 * jumps) as u16).to_be_bytes());
    let rdata = msg.len() as u16;
    for i in 0..jumps {
        let target = if i == 0 {
            rr1
        } else {
            rdata + 2 * (i as u16 - 1)
        };
        msg.extend_from_slice(&[0xc0 | (target >> 8) as u8, target as u8]);
    }
    let last = if jumps == 0 {
        rr1
    } else {
        rdata + 2 * (jumps as u16 - 1)
    };
    msg.extend_from_slice(&[0xc0 | (last >> 8) as u8, last as u8]);
    msg.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
    msg
}

#[test]
fn pointer_chain_within_128_jumps_decodes() {
    // 1 pointer from the record owner plus 100 in the chain: 101 jumps.
    let msg = Message::decode(&pointer_chain(100)).unwrap();
    assert_eq!(msg.answers[1].name.to_string(), "");
    assert_eq!(msg.answers[1].data, RData::A(Ipv4Addr::new(1, 2, 3, 4)));
}

#[test]
fn more_than_128_pointer_jumps_is_a_loop_error() {
    // 1 pointer from the record owner plus 130 in the chain: 131 jumps.
    assert_eq!(
        Message::decode(&pointer_chain(130)),
        Err(DecodeError::PointerLoop)
    );
}

#[test]
fn reserved_label_type_is_rejected() {
    let mut msg = vec![0u8; 12];
    msg[5] = 1;
    msg.extend_from_slice(&[0x40, 0, 0, 1, 0, 1]);
    assert_eq!(Message::decode(&msg), Err(DecodeError::BadLabel));
}

#[test]
fn label_longer_than_63_is_rejected_by_encoder_input() {
    assert!(Name::parse(&"a".repeat(64)).is_err());
    assert!(Name::parse(&format!("{}.com", "a".repeat(63))).is_ok());
}

#[test]
fn unknown_record_type_decodes_as_other() {
    // Captured A response with the A rtype rewritten to 99 (unknown).
    let mut bytes = hex(captured::A_EXAMPLE);
    // First answer starts after header(12) + question(13 + 4); its type is at +13 (name is a pointer, 2 bytes).
    let rr = 12 + 13 + 4;
    assert_eq!(&bytes[rr..rr + 2], &[0xc0, 0x0c]);
    bytes[rr + 3] = 99;
    let msg = Message::decode(&bytes).unwrap();
    assert!(matches!(msg.answers[0].data, RData::Other(_)));
    assert_eq!(msg.answers[0].rtype, 99);
}

#[test]
fn a_record_with_wrong_length_is_rejected() {
    let mut bytes = hex(captured::A_EXAMPLE);
    let rr = 12 + 13 + 4;
    // rdlength of the first answer is at rr + 2 + 2 + 2 + 4 = rr + 10.
    bytes[rr + 11] = 5;
    assert_eq!(Message::decode(&bytes), Err(DecodeError::BadRdata));
}

#[test]
fn encoder_output_decodes_back() {
    let name = Name::parse("_sip._udp.example.org").unwrap();
    let mut rng = SplitMix64::new(9);
    for _ in 0..16 {
        let id = rng.next_u32() as u16;
        let msg = Message::decode(&encode_query(id, &name, 33, 1232)).unwrap();
        assert_eq!(msg.header.id, id);
        assert_eq!(msg.questions[0].name, name);
    }
}

#[test]
fn a_reply_has_the_id_and_the_question_of_the_query() {
    let name = |n: &str| uniproxy_dns::Name::parse(n).unwrap();
    let query = wire::encode_query(0x1234, &name("app.test"), wire::TYPE_A, 1232);
    let reply = |id, qname: &str, qtype| common::response(id, 0, false, qname, qtype, &[common::a(qname, [10, 0, 0, 1])], &[]);
    let good = reply(0x1234, "app.test", wire::TYPE_A);
    assert!(wire::is_reply(&query, &good) && !wire::is_truncated(&good));
    assert!(wire::is_reply(&query, &reply(0x1234, "APP.test", wire::TYPE_A)), "some servers change the case");
    assert!(wire::is_truncated(&common::response(1, 0, true, "app.test", wire::TYPE_A, &[], &[])));
    let with = |at: usize, byte| {
        let mut changed = good.clone();
        changed[at] = byte;
        changed
    };
    for (bad, why) in [
        (with(2, 0xa8), "not the answer to a query"),
        (with(5, 0), "no question"),
        (with(5, 2), "two questions"),
        (reply(0x1235, "app.test", wire::TYPE_A), "id"),
        (reply(0x1234, "apq.test", wire::TYPE_A), "name"),
        (reply(0x1234, "app.test", wire::TYPE_AAAA), "type"),
        (query.clone(), "a query"),
        (good[..20].to_vec(), "cut"),
        (Vec::new(), "empty"),
    ] {
        assert!(!wire::is_reply(&query, &bad), "{why}");
    }
}
