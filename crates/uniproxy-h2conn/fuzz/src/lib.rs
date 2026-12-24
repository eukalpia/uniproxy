//! What the targets share: the loop of a caller of the connection state machine.

use uniproxy_h2conn::{Connection, Event};

/// Feeds `input`, drains events, flushes output, advances the clock, and presents the
/// unconsumed tail again.
pub fn drive(mut conn: Connection, input: &[u8]) {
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

        // Heads: pseudo-headers come first, as the Event docs promise.
        while let Some(event) = conn.poll_event() {
            if let Event::Data { stream, data, .. } = &event {
                conn.consumed(*stream, data.len());
            }
            if let Event::Request { headers, .. } | Event::Response { headers, .. } = &event {
                let mut seen_regular = false;
                for (name, _) in headers.iter() {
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
}
