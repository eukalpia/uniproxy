//! Arbitrary input after a valid preface and SETTINGS: no panic, and the
//! buffers stay within their configured bounds.

mod support;
use support::*;

use proptest::prelude::*;

const SLACK: usize = 64 * 1024;

fn check_bounds(conn: &Connection, settings: &ServerSettings) {
    assert!(conn.pending_output().len() <= settings.max_pending_output + SLACK);
    assert!(conn.pending_events() <= settings.max_pending_events + 128);
    assert!(conn.buffered_header_bytes() <= settings.max_header_block_bytes);
}

/// Feeds `bytes` in chunks, draining events and output as an I/O loop would.
fn drive(conn: &mut Connection, bytes: &[u8], settings: &ServerSettings) {
    let mut pos = 0;
    let mut stalled = 0;
    while pos < bytes.len() {
        match conn.feed(&bytes[pos..], 0) {
            Ok(0) | Err(_) => {
                stalled += 1;
                if stalled > 2 {
                    break;
                }
            }
            Ok(n) => {
                pos += n;
                stalled = 0;
            }
        }
        while conn.poll_event().is_some() {}
        let out = conn.pending_output().len();
        conn.consume_output(out);
        check_bounds(conn, settings);
    }
}

fn arbitrary_frames() -> impl Strategy<Value = Vec<(u8, u8, u32, Vec<u8>)>> {
    prop::collection::vec(
        (
            0u8..=12,
            any::<u8>(),
            0u32..=7,
            prop::collection::vec(any::<u8>(), 0..48),
        ),
        0..120,
    )
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn arbitrary_bytes_never_panic_and_stay_bounded(
        bytes in prop::collection::vec(any::<u8>(), 0..4096),
    ) {
        let settings = ServerSettings::default();
        let mut conn = Connection::new(settings.clone());
        let mut wire = Client::preface();
        wire.extend(bytes);
        drive(&mut conn, &wire, &settings);
        let _ = conn.tick(1 << 40);
        let _ = conn.feed(&[], 0);
    }

    #[test]
    fn frame_shaped_input_never_panics_and_stays_bounded(frames in arbitrary_frames()) {
        let settings = ServerSettings {
            max_header_block_bytes: 4096,
            ..ServerSettings::default()
        };
        let mut conn = Connection::new(settings.clone());
        let mut wire = Client::preface();
        wire.extend(Client::settings(&[]));
        for (ty, fl, sid, payload) in &frames {
            wire.extend(Client::raw(*ty, *fl, *sid, payload));
        }
        drive(&mut conn, &wire, &settings);
        if conn.is_closed() {
            prop_assert!(conn.feed(&[0; 9], 0).is_err());
        }
    }
}
