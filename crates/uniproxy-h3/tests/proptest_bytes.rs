//! Arbitrary bytes from a peer, after a valid start: no panic, no loop, and the buffers stay
//! within their bounds whatever arrives.

use proptest::prelude::*;
use uniproxy_h3::{Connection, Settings};

use crate::support::feed;
use crate::support::raw::{SETTINGS_T, frame};

/// The bounds the test checks: events and output are bounded by the settings, plus the slack of
/// the few events one call can add.
const EVENT_SLACK: usize = 4;

fn feed_all(conn: &mut Connection, stream: u64, chunks: &[Vec<u8>], fin: bool, settings: &Settings) {
    for (i, chunk) in chunks.iter().enumerate() {
        let last = i + 1 == chunks.len();
        let mut rest: &[u8] = chunk;
        let mut stalls = 0;
        while !rest.is_empty() {
            match feed(conn, stream, rest, fin && last, 0) {
                Ok(0) => {
                    stalls += 1;
                    // Events are full: the application takes them, as its loop would.
                    while conn.poll_event().is_some() {}
                    if stalls > 4 {
                        break;
                    }
                }
                Ok(n) => {
                    rest = &rest[n..];
                    stalls = 0;
                }
                Err(_) => return,
            }
            while conn.poll_event().is_some() {}
            assert!(conn.pending_events() <= settings.max_pending_events + EVENT_SLACK);
            assert!(conn.pending_output_bytes() < 1 << 20, "output grew without bound");
            assert!(conn.open_streams() <= settings.max_request_streams as usize);
        }
        while conn.poll_output().is_some() {}
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn random_bytes_on_a_request_stream_never_break_the_bounds(
        stream in prop_oneof![Just(0u64), Just(4u64), Just(8u64)],
        chunks in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..96), 0..24),
        fin in any::<bool>(),
    ) {
        let settings = Settings::default();
        let mut server = Connection::server(settings.clone());
        feed_all(&mut server, stream, &chunks, fin, &settings);
        prop_assert!(server.open_streams() <= settings.max_request_streams as usize);
    }

    #[test]
    fn random_bytes_on_the_control_stream_never_panic(
        chunks in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..96), 0..24),
    ) {
        let settings = Settings::client();
        let mut client = Connection::client(settings.clone());
        let mut first = vec![0x00];
        first.extend(frame(SETTINGS_T, &[0x06, 0x80, 0x01]));
        let _ = feed(&mut client, 3, &first, false, 0);
        feed_all(&mut client, 3, &chunks, false, &settings);
    }

    #[test]
    fn random_bytes_on_a_unidirectional_stream_never_panic(
        stream in prop_oneof![Just(2u64), Just(3u64), Just(6u64), Just(10u64), Just(14u64)],
        chunks in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..96), 0..24),
    ) {
        let settings = Settings::default();
        let mut server = Connection::server(settings.clone());
        feed_all(&mut server, stream, &chunks, false, &settings);
    }

    #[test]
    fn a_peers_random_header_block_never_stores_more_than_its_limits(
        block in proptest::collection::vec(any::<u8>(), 0..400),
    ) {
        // A valid HEADERS frame around random QPACK bytes: the head is accepted, refused, or
        // the stream is reset, and the decoder holds no more than the limit allows.
        let settings = Settings::default();
        let mut server = Connection::server(settings.clone());
        let mut bytes = frame(0x01, &block);
        bytes.extend(frame(0x00, b"x"));
        let _ = feed(&mut server, 0, &bytes, true, 0);
        let mut total = 0usize;
        while let Some(e) = server.poll_event() {
            if let uniproxy_h3::Event::Request { headers, .. } = &e {
                let size: usize = headers.iter().map(|(n, v)| n.len() + v.len() + 32).sum();
                prop_assert!(size as u64 <= settings.max_field_section_size);
                prop_assert!(headers.len() <= settings.max_field_count);
            }
            total += 1;
        }
        prop_assert!(total < 8);
    }
}
