//! What the targets share: the loop of a caller of the connection state machine. The bytes the
//! target fuzzes are fed as one stream, in pieces of sizes the input chooses.

use bytes::Bytes;
use uniproxy_h3::{Connection, Event, Output};

/// Feeds `input` to `stream` and drains what the machine says, as a transport loop would.
/// Every failure must be a closed connection, and nothing may loop.
pub fn drive(mut conn: Connection, stream: u64, input: &[u8]) {
    let mut pos = 0usize;
    for step in 0..4096usize {
        if pos >= input.len() {
            break;
        }
        // The piece size comes from the input itself, so the cuts vary with it.
        let size = 1 + usize::from(input[pos]) % 32;
        let end = (pos + size).min(input.len());
        let piece = &input[pos..end];
        let fin = end == input.len() && step % 2 == 0;
        let mut left = Bytes::copy_from_slice(piece);
        match conn.recv(stream, &mut left, fin, step as u64) {
            Ok(()) => {
                let taken = piece.len() - left.len();
                pos += taken;
                if taken == 0 && conn.pending_events() == 0 {
                    break;
                }
            }
            Err(_) => {
                assert!(conn.is_closed(), "recv failed but the connection is not closed");
                break;
            }
        }
        while let Some(event) = conn.poll_event() {
            if let Event::Request { headers, .. } | Event::Response { headers, .. } = &event {
                // Pseudo-headers come first, as the Event docs promise.
                let mut regular = false;
                for (name, _) in headers.iter() {
                    if name.first() == Some(&b':') {
                        assert!(!regular, "pseudo-header after a regular one");
                    } else {
                        regular = true;
                    }
                }
            }
        }
        while let Some(out) = conn.poll_output() {
            if let Output::Close { .. } = out {
                assert!(conn.is_closed());
            }
        }
    }
    assert!(conn.open_streams() <= 100, "more request streams than allowed");
}
