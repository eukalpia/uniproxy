//! What the application sends: responses, resets, shutdown and SETTINGS changes.

use super::*;

impl Connection {
    /// Queues HEADERS (and CONTINUATION if needed) for a response or for
    /// trailers. The fields are validated (RFC 9113 8.2 and 8.3) and encoded
    /// with the peer's HPACK table. The first call on a stream is the response;
    /// later calls are trailers and must set `end_stream`.
    pub fn send_headers(
        &mut self,
        stream: u32,
        fields: &[(&[u8], &[u8])],
        end_stream: bool,
    ) -> Result<(), SendError> {
        if self.closed.is_some() {
            return Err(SendError::Closed);
        }
        let st = self.streams.get(&stream).ok_or(SendError::StreamNotOpen)?;
        if st.state == State::HalfClosedLocal {
            return Err(SendError::StreamNotOpen);
        }
        let trailers = st.response_sent;
        if trailers && !end_stream {
            return Err(SendError::TrailersMustEndStream);
        }
        let kind = if trailers {
            MessageKind::Trailers
        } else {
            MessageKind::Response
        };
        validate_fields(stream, kind, fields.iter().copied())
            .map_err(|_| SendError::InvalidFields)?;
        if let Some(max) = self.peer_max_header_list {
            let size: usize = fields
                .iter()
                .map(|(n, v)| n.len() + v.len() + uniproxy_h2::hpack::ENTRY_OVERHEAD)
                .sum();
            if size > max as usize {
                return Err(SendError::HeaderListTooLarge);
            }
        }

        let mut block = Vec::new();
        self.encoder.encode(
            fields.iter().map(|&(n, v)| (n, v, indexing_for(n))),
            &mut block,
        );
        let max = self.peer_max_frame as usize;
        let mut first = true;
        // An empty block (empty trailers) still needs one HEADERS frame.
        let chunks: Vec<&[u8]> = if block.is_empty() {
            vec![&block[..]]
        } else {
            block.chunks(max).collect()
        };
        let last_index = chunks.len() - 1;
        for (i, part) in chunks.iter().enumerate() {
            let end_headers = i == last_index;
            if first {
                encoded(frame::encode_headers(
                    &mut self.out,
                    stream,
                    end_stream,
                    end_headers,
                    None,
                    part,
                ));
                first = false;
            } else {
                encoded(frame::encode_continuation(
                    &mut self.out,
                    stream,
                    end_headers,
                    part,
                ));
            }
        }
        if let Some(st) = self.streams.get_mut(&stream) {
            st.response_sent = true;
        }
        if end_stream {
            self.end_server_side(stream);
        }
        Ok(())
    }

    /// Queues as much of `data` as the flow-control windows and the output allow.
    /// Returns the number of bytes accepted. END_STREAM is set only when all of `data`
    /// was accepted. A short write marks the stream blocked; `Writable` follows the
    /// WINDOW_UPDATE that reopens it, or the write that makes room.
    ///
    /// The windows alone are no bound: the peer sets them, and one that grants 2 GiB and
    /// reads nothing would have all of it kept here.
    pub fn send_data(
        &mut self,
        stream: u32,
        data: &[u8],
        end_stream: bool,
    ) -> Result<usize, SendError> {
        if self.closed.is_some() {
            return Err(SendError::Closed);
        }
        let st = self.streams.get(&stream).ok_or(SendError::StreamNotOpen)?;
        if st.state == State::HalfClosedLocal {
            return Err(SendError::StreamNotOpen);
        }
        if !st.response_sent {
            return Err(SendError::HeadersNotSent);
        }
        let window = st.send_window.min(self.send_window).max(0);
        let room = self.cfg.max_pending_output.saturating_sub(self.out_len());
        let allowed = (data.len() as i64).min(window).min(room as i64) as usize;
        self.out_blocked |= allowed == room && allowed < data.len();
        let max = self.peer_max_frame as usize;
        let complete = allowed == data.len();

        if data.is_empty() {
            if end_stream {
                encoded(frame::encode_data(&mut self.out, stream, true, &[]));
            }
        } else {
            let mut off = 0;
            while off < allowed {
                let n = (allowed - off).min(max);
                let last = complete && end_stream && off + n == allowed;
                encoded(frame::encode_data(
                    &mut self.out,
                    stream,
                    last,
                    &data[off..off + n],
                ));
                off += n;
            }
        }

        self.send_window -= allowed as i64;
        if let Some(st) = self.streams.get_mut(&stream) {
            st.send_window -= allowed as i64;
            if !data.is_empty() {
                st.send_blocked = !complete;
            }
        }
        if complete && end_stream {
            self.end_server_side(stream);
        }
        Ok(allowed)
    }

    /// Queues RST_STREAM and closes the stream. Unknown or finished streams are a
    /// no-op. Resets sent here are not counted as own resets: the application
    /// chose them.
    pub fn send_reset(&mut self, stream: u32, code: ErrorCode) -> Result<(), SendError> {
        if self.closed.is_some() {
            return Err(SendError::Closed);
        }
        if self.streams.remove(&stream).is_some() {
            self.tombstone(stream);
            self.write_rst(stream, code);
        }
        Ok(())
    }

    /// Starts shutdown. NO_ERROR is graceful: GOAWAY(2^31-1), a PING, and after
    /// the PING ACK the final GOAWAY with the last processed stream id, so
    /// in-flight streams finish. Any other code closes the connection at once.
    pub fn go_away(&mut self, code: ErrorCode) {
        if self.closed.is_some() {
            return;
        }
        if code == ErrorCode::NO_ERROR {
            if self.shutdown == Shutdown::Running {
                self.write_goaway(MAX_STREAM_ID, ErrorCode::NO_ERROR);
                encoded(frame::encode_ping(&mut self.out, false, GRACEFUL_OPAQUE));
                self.shutdown = Shutdown::GracefulPending;
            }
        } else {
            let last = self.goaway_last();
            self.write_goaway(last, code);
            self.closed = Some(code);
            self.block = None;
        }
    }

    /// Lowers or raises SETTINGS_HEADER_TABLE_SIZE. The change takes effect when
    /// the peer ACKs it. A decrease obliges the peer to start its next header
    /// block with a dynamic table size update (RFC 7541 section 4.2). Values are
    /// capped at 1 MiB.
    pub fn set_header_table_size(&mut self, size: u32) -> Result<(), SendError> {
        if self.closed.is_some() {
            return Err(SendError::Closed);
        }
        let size = size.min(MAX_TABLE_SIZE);
        let mut f = Vec::new();
        encoded(frame::encode_settings(
            &mut f,
            &[(setting_id::HEADER_TABLE_SIZE, size)],
        ));
        self.push_out(&f);
        self.unacked.push_back(Some(size));
        Ok(())
    }
}

/// Fields that must not enter the shared dynamic table.
fn indexing_for(name: &[u8]) -> Indexing {
    match name {
        b"authorization" | b"cookie" | b"set-cookie" | b"proxy-authorization" => Indexing::Never,
        _ => Indexing::Incremental,
    }
}
