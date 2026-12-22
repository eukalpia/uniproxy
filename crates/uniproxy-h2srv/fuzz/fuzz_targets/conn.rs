#![no_main]

//! Server connection state machine after a valid client preface. The fuzzed bytes are the
//! frames that follow the preface. The loop does what a caller does: feed, drain events, flush
//! output, advance the clock, and present the unconsumed tail again.

use libfuzzer_sys::fuzz_target;
use uniproxy_h2srv::{Connection, Event, ServerSettings};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

fuzz_target!(|data: &[u8]| {
    let mut input = PREFACE.to_vec();
    input.extend_from_slice(data);

    let mut conn = Connection::new(ServerSettings::default());
    let mut pos = 0usize;
    let mut now_ms = 0u64;

    for _ in 0..4096 {
        let rest = &input[pos..];
        let n = match conn.feed(rest, now_ms) {
            Ok(n) => n,
            Err(_) => {
                // A failed connection is closed and says so.
                assert!(conn.is_closed(), "feed failed but the connection is not closed");
                break;
            }
        };
        assert!(n <= rest.len(), "feed consumed {n} of {} bytes", rest.len());
        pos += n;

        // Request headers: pseudo-headers come first, as the Event docs promise.
        while let Some(event) = conn.poll_event() {
            if let Event::Data { stream, data, .. } = &event {
                conn.consumed(*stream, data.len());
            }
            if let Event::Request { headers, .. } = &event {
                let mut seen_regular = false;
                for (name, _) in headers {
                    if name.first() == Some(&b':') {
                        assert!(!seen_regular, "pseudo-header after a regular header");
                    } else {
                        seen_regular = true;
                    }
                }
            }
        }

        let out = conn.pending_output().len();
        conn.consume_output(out);

        now_ms = now_ms.wrapping_add(1000);
        if conn.tick(now_ms).is_err() {
            assert!(conn.is_closed(), "tick failed but the connection is not closed");
            break;
        }
        if n == 0 || pos == input.len() {
            break;
        }
    }
});
