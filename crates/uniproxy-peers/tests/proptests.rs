//! Property tests: no input panics, and the varint round-trips for every u64.

use proptest::prelude::*;
use uniproxy_peers::session::{Role, Session};
use uniproxy_peers::varint::{decode_varint, encode_varint};
use uniproxy_peers::wire::parse_frame;

proptest! {
    #[test]
    fn varint_round_trips(v in any::<u64>()) {
        let mut buf = Vec::new();
        encode_varint(&mut buf, v);
        prop_assert!(buf.len() <= 10);
        prop_assert_eq!(decode_varint(&buf), Ok((v, buf.len())));
    }

    #[test]
    fn varint_decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
        let _ = decode_varint(&bytes);
    }

    #[test]
    fn frame_parse_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = parse_frame(&bytes);
    }

    #[test]
    fn accept_session_never_panics_on_random_bytes(
        chunks in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..200), 0..20),
        prefix_ok in any::<bool>(),
    ) {
        let mut s = Session::new(Role::Accept, "b", "a").unwrap().with_known_peers(&["a"]);
        if prefix_ok {
            s.feed(b"HAProxyS 2.1\nb\na 0 1\n");
        }
        for c in &chunks {
            s.on_tick(1);
            s.feed(c);
            while s.poll_output().is_some() {}
        }
    }

    #[test]
    fn established_session_never_panics_on_random_frames(
        chunks in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..300), 0..30),
    ) {
        let mut s = Session::new(Role::Accept, "b", "a").unwrap().with_known_peers(&["a"]);
        s.feed(b"HAProxyS 2.1\nb\na 0 1\n");
        // Classes 0, 1 and 10 with random types, so the stick-table paths get exercised.
        for (i, c) in chunks.iter().enumerate() {
            let mut data = Vec::new();
            if let Some(&first) = c.first() {
                data.push([0u8, 1, 10][i % 3]);
                data.push(first);
                data.extend_from_slice(&c[1..]);
            }
            s.on_tick(i as u64);
            s.feed(&data);
            while s.poll_output().is_some() {}
        }
    }
}
