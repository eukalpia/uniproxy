//! Hardening: decoding arbitrary bytes never panics and always returns.

use proptest::prelude::*;
use uniproxy_dns::Name;
use uniproxy_dns::wire::{Message, encode_query};

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    fn decode_never_panics_on_arbitrary_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = Message::decode(&bytes);
        let _ = Message::decode_questions(&bytes);
    }

    #[test]
    fn decode_accepts_header_shaped_noise_without_looping(
        mut bytes in proptest::collection::vec(any::<u8>(), 12..512),
        qd in 0u8..4,
    ) {
        // Force header counts that drive the record loops, so the walk is actually exercised.
        bytes[4] = 0;
        bytes[5] = qd;
        bytes[6] = 0;
        bytes[7] = 0xff;
        let _ = Message::decode(&bytes);
    }

    #[test]
    fn encoded_queries_round_trip(
        id in any::<u16>(),
        labels in proptest::collection::vec("[a-z0-9]{1,20}", 1..5),
        qtype in prop_oneof![Just(1u16), Just(28u16), Just(33u16)],
        payload in 512u16..=65535,
    ) {
        let text = labels.join(".");
        let name = Name::parse(&text).unwrap();
        let bytes = encode_query(id, &name, qtype, payload);
        let msg = Message::decode(&bytes).unwrap();
        prop_assert_eq!(msg.header.id, id);
        prop_assert_eq!(&msg.questions[0].name, &name);
        prop_assert_eq!(msg.questions[0].qtype, qtype);
        prop_assert_eq!(msg.additional[0].class, payload);
    }
}
