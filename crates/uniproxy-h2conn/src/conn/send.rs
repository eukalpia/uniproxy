//! What the application sends: requests or responses, resets, shutdown and SETTINGS changes.

use super::*;

impl Connection {
    /// Whether the server takes extended CONNECT (RFC 8441), a stream for another protocol.
    /// `None`: its SETTINGS are not here yet.
    pub fn takes_connect_protocol(&self) -> Option<bool> {
        (self.phase == Phase::Running).then_some(self.peer_connect_protocol)
    }

    /// Opens a stream with a request (client side). `end_stream`: it has no body. The fields are
    /// validated like those of [`Connection::send_headers`]; `:protocol` only for a server that
    /// [takes it](Connection::takes_connect_protocol).
    pub fn open(&mut self, fields: &[(&[u8], &[u8])], end_stream: bool) -> Result<u32, SendError> {
        if self.closed.is_some() {
            return Err(SendError::Closed);
        }
        if self.capacity() == 0 {
            return Err(SendError::NoCapacity);
        }
        let stream = if self.highest == 0 { 1 } else { self.highest + 2 };
        let kind = match fields.iter().any(|&(n, _)| n == b":protocol") {
            true if self.takes_connect_protocol() != Some(true) => return Err(SendError::InvalidFields),
            true => MessageKind::ExtendedConnect,
            false => MessageKind::Request,
        };
        self.check_fields(stream, kind, fields)?;
        self.highest = stream;
        let mut st = Stream::new(self.stream_window, self.peer_initial_window);
        st.head_sent = true;
        st.head_request = fields.iter().any(|&(n, v)| n == b":method" && v == b"HEAD");
        self.streams.insert(stream, st);
        self.write_block(stream, fields, end_stream);
        if end_stream {
            self.end_local(stream);
        }
        Ok(stream)
    }

    /// Queues HEADERS (and CONTINUATION if needed) for a response or for
    /// trailers. The fields are validated (RFC 9113 8.2 and 8.3) and encoded
    /// with the peer's HPACK table. The first call on a server's stream is the
    /// response, unless it is interim (1xx): those come first and do not end
    /// the stream. Later calls, and all calls on the client side, are trailers
    /// and must set `end_stream`.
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
        // An interim response (1xx) comes before the answer and cannot end the stream. It does
        // not make the answer's HEADERS into trailers.
        let interim = fields.first().is_some_and(|(n, v)| *n == b":status" && v.first() == Some(&b'1'));
        // (101 does not exist in HTTP/2: RFC 9113 section 8.6.)
        if interim && (end_stream || st.head_sent || fields[0].1 == b"101") {
            return Err(SendError::InvalidFields);
        }
        let trailers = st.head_sent;
        if trailers && !end_stream {
            return Err(SendError::TrailersMustEndStream);
        }
        let kind = if trailers {
            MessageKind::Trailers
        } else {
            MessageKind::Response
        };
        self.check_fields(stream, kind, fields)?;
        self.write_block(stream, fields, end_stream);
        if let Some(st) = self.streams.get_mut(&stream)
            && !interim
        {
            st.head_sent = true;
        }
        if end_stream {
            self.end_local(stream);
        }
        Ok(())
    }

    fn check_fields(&self, stream: u32, kind: MessageKind, fields: &[(&[u8], &[u8])]) -> Result<(), SendError> {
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
        Ok(())
    }

    /// Writes one header block as HEADERS and as many CONTINUATION frames as it takes.
    fn write_block(&mut self, stream: u32, fields: &[(&[u8], &[u8])], end_stream: bool) {
        let mut block = Vec::with_capacity(256);
        self.encoder.encode(
            fields.iter().map(|&(n, v)| (n, v, indexing_for(n))),
            &mut block,
        );
        let max = self.peer_max_frame as usize;
        // An empty block (empty trailers) still needs one HEADERS frame.
        let (first, mut rest) = block.split_at(block.len().min(max));
        encoded(frame::encode_headers(&mut self.out, stream, end_stream, rest.is_empty(), None, first));
        while !rest.is_empty() {
            let (part, more) = rest.split_at(rest.len().min(max));
            encoded(frame::encode_continuation(&mut self.out, stream, more.is_empty(), part));
            rest = more;
        }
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
        if !st.head_sent {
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
            self.end_local(stream);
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
            self.tombstone(stream, false);
            self.write_rst(stream, code);
        }
        Ok(())
    }

    /// Resets a stream whose request was rejected as malformed, counting toward own-reset and
    /// glitch limits so repeated bad requests close the connection.
    pub fn reject_stream(&mut self, stream: u32, code: ErrorCode) {
        if self.closed.is_some() {
            return;
        }
        let _ = self.streams.remove(&stream);
        self.tombstone(stream, false);
        self.write_rst(stream, code);
        if self.own_resets.hit(self.last_now, self.cfg.abuse.window_ms) > self.cfg.abuse.own_resets_per_window {
            let _ = self.fail(ErrorCode::ENHANCE_YOUR_CALM, "too many resets from errors");
            return;
        }
        let _ = self.glitch();
    }

    /// Asks the peer whether it is still there. It has to answer at once (RFC 9113, section 6.7).
    pub fn ping(&mut self) {
        if self.closed.is_none() && !self.asked {
            self.asked = true;
            encoded(frame::encode_ping(&mut self.out, false, ALIVE_OPAQUE));
        }
    }

    /// Whether the last [`ping`](Self::ping) has not been answered yet.
    pub fn awaits_answer(&self) -> bool {
        self.asked
    }

    /// Starts shutdown. NO_ERROR is graceful: GOAWAY(2^31-1), a PING, and after
    /// the PING ACK the final GOAWAY with the last processed stream id, so
    /// in-flight streams finish (a client says so once, and opens no more streams). Any other
    /// code closes the connection at once.
    pub fn go_away(&mut self, code: ErrorCode) {
        if self.closed.is_some() {
            return;
        }
        if code == ErrorCode::NO_ERROR {
            if self.shutdown == Shutdown::Running && self.role == Role::Client {
                self.write_goaway(0, ErrorCode::NO_ERROR);
                self.shutdown = Shutdown::Graceful { last: 0 };
            } else if self.shutdown == Shutdown::Running {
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

    /// The last words of a connection that ends now, and not for an error: which stream was the
    /// last one handled. The peer can send all later requests again elsewhere. For
    /// [`go_away`](Self::go_away) there is no time left.
    pub fn last_words(&mut self) {
        if self.closed.is_none() && !matches!(self.shutdown, Shutdown::Graceful { .. }) {
            let last = self.goaway_last();
            self.shutdown = Shutdown::Graceful { last };
            self.write_goaway(last, ErrorCode::NO_ERROR);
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
    if is_secret(name) { Indexing::Never } else { Indexing::Incremental }
}
