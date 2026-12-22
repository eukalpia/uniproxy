//! Receive credit, waking blocked streams, and the output buffer.

use super::*;

impl Connection {
    /// Returns `n` bytes of receive credit. A WINDOW_UPDATE goes out once the
    /// credit reaches half the window, on the connection and on the stream.
    pub(super) fn release(&mut self, stream: Option<u32>, n: u32) {
        if n == 0 || self.closed.is_some() {
            return;
        }
        self.recv_credit = self.recv_credit.saturating_add(n);
        if self.recv_credit >= self.conn_threshold {
            let inc = std::mem::take(&mut self.recv_credit);
            self.recv_window += i64::from(inc);
            self.write_window_update(0, inc);
        }
        if let Some(sid) = stream
            && let Some(st) = self.streams.get_mut(&sid)
        {
            st.recv_credit = st.recv_credit.saturating_add(n);
            if st.recv_credit >= self.stream_threshold {
                let inc = std::mem::take(&mut st.recv_credit);
                st.recv_window += i64::from(inc);
                self.write_window_update(sid, inc);
            }
        }
    }

    /// Marks streams that are both blocked and writable, and emits `Writable`.
    pub(super) fn wake_blocked(&mut self) {
        if self.send_window <= 0 || self.out_blocked {
            return;
        }
        let mut woken: Vec<u32> = self
            .streams
            .iter_mut()
            .filter_map(|(sid, st)| {
                (st.send_blocked && st.send_window > 0).then(|| {
                    st.send_blocked = false;
                    *sid
                })
            })
            .collect();
        woken.sort_unstable();
        for stream in woken {
            self.events
                .push_back(Event::Writable { stream });
        }
    }

    pub(super) fn wake_stream(&mut self, sid: u32) {
        if self.send_window <= 0 || self.out_blocked {
            return;
        }
        if let Some(st) = self.streams.get_mut(&sid)
            && st.send_blocked
            && st.send_window > 0
        {
            st.send_blocked = false;
            self.events
                .push_back(Event::Writable { stream: sid });
        }
    }


    pub(super) fn out_len(&self) -> usize {
        self.out.len() - self.out_start
    }

    pub(super) fn push_out(&mut self, bytes: &[u8]) {
        self.out.extend_from_slice(bytes);
    }

    pub(super) fn write_rst(&mut self, sid: u32, code: ErrorCode) {
        encoded(frame::encode_rst_stream(&mut self.out, sid, code));
    }

    pub(super) fn write_goaway(&mut self, last: u32, code: ErrorCode) {
        encoded(frame::encode_goaway(&mut self.out, last, code, &[]));
    }

    pub(super) fn write_window_update(&mut self, sid: u32, inc: u32) {
        encoded(frame::encode_window_update(&mut self.out, sid, inc));
    }
}

/// Every encoder call here is within range by construction (stream ids come
/// from the parser, lengths are bounded by the frame size), so an error would
/// be a bug, not a peer error.
pub(super) fn encoded(r: Result<(), EncodeError>) {
    debug_assert!(r.is_ok(), "frame encoding failed: {r:?}");
}
