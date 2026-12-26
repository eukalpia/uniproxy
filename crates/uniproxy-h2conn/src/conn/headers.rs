//! Header blocks from the peer: assembling HEADERS with CONTINUATION; requests, responses and
//! trailers.

use uniproxy_h2::Fields;

use super::*;

impl Connection {
    pub(super) fn start_block(&mut self, sid: u32, end_stream: bool, block: &[u8], end_headers: bool) -> Step {
        if sid.is_multiple_of(2) {
            return Err(self.fail(
                ErrorCode::PROTOCOL_ERROR,
                "even (server-initiated) stream id",
            ));
        }
        let kind = if let Some(st) = self.streams.get(&sid) {
            if st.head_received { Kind::Trailers } else { Kind::Response }
        } else if sid <= self.highest {
            match self.tombstone_of(sid) {
                Some(by_peer) => Kind::Discard { by_peer },
                None => return Err(self.fail(ErrorCode::PROTOCOL_ERROR, "unexpected stream id")),
            }
        } else if self.role == Role::Client {
            return Err(self.fail(ErrorCode::PROTOCOL_ERROR, "HEADERS on idle stream"));
        } else {
            self.highest = sid;
            match self.shutdown {
                Shutdown::Graceful { last } if sid > last => Kind::Refused {
                    after_shutdown: true,
                },
                _ if self.streams.len() >= self.cfg.max_concurrent_streams as usize => {
                    Kind::Refused {
                        after_shutdown: false,
                    }
                }
                _ => Kind::New,
            }
        };
        if block.len() > self.cfg.max_header_block_bytes {
            return Err(self.fail(ErrorCode::ENHANCE_YOUR_CALM, "header block too large"));
        }
        if end_headers {
            return self.finish_block(sid, end_stream, kind, block);
        }
        self.block = Some(Block {
            stream: sid,
            end_stream,
            kind,
            buf: block.to_vec(),
            continuations: 0,
            started_ms: self.last_now,
        });
        Ok(())
    }

    pub(super) fn on_continuation(&mut self, sid: u32, end_headers: bool, block: &[u8]) -> Step {
        let max = self.cfg.abuse.max_continuation_frames;
        let cap = self.cfg.max_header_block_bytes;
        let Some(open) = self.block.as_ref() else {
            return Err(self.fail(ErrorCode::PROTOCOL_ERROR, "CONTINUATION without HEADERS"));
        };
        if open.stream != sid {
            return Err(self.fail(ErrorCode::PROTOCOL_ERROR, "CONTINUATION for another stream"));
        }
        if open.continuations >= max {
            return Err(self.fail(ErrorCode::ENHANCE_YOUR_CALM, "too many CONTINUATION frames"));
        }
        if open.buf.len() + block.len() > cap {
            return Err(self.fail(ErrorCode::ENHANCE_YOUR_CALM, "header block too large"));
        }
        if block.is_empty() {
            self.count_empty()?;
        }
        let open = self.block.as_mut().expect("checked above");
        open.continuations += 1;
        open.buf.extend_from_slice(block);
        if end_headers {
            let done = self.block.take().expect("checked above");
            self.finish_block(done.stream, done.end_stream, done.kind, &done.buf)
        } else {
            Ok(())
        }
    }

    /// Decodes a complete block (always, for HPACK), then acts on its kind.
    fn finish_block(&mut self, stream: u32, end_stream: bool, kind: Kind, block: &[u8]) -> Step {
        if self.expect_table_update {
            // RFC 7541 4.2: the first block after the change starts with an update.
            let is_update = block.first().is_some_and(|&b| b & 0xe0 == 0x20);
            if !is_update {
                return Err(self.fail(
                    ErrorCode::COMPRESSION_ERROR,
                    "missing dynamic table size update",
                ));
            }
            self.expect_table_update = false;
        }
        // Mostly enough: a block says in some bytes what takes several times as many.
        let mut fields = Fields::with_capacity(16, 256 + 2 * block.len());
        let limits = self.decode_limits;
        if self.decoder.decode(block, &limits, &mut |n, v, _| fields.push(n, v)).is_err() {
            return Err(self.fail(ErrorCode::COMPRESSION_ERROR, "HPACK decoding failed"));
        }
        match kind {
            Kind::Discard { by_peer } => self.after_reset_headers(stream, by_peer, end_stream),
            Kind::Refused { after_shutdown } => self.refuse(stream, after_shutdown),
            Kind::Trailers => self.on_trailers(stream, end_stream, fields),
            Kind::New => self.on_request(stream, end_stream, fields),
            Kind::Response => self.on_response(stream, end_stream, fields),
        }
    }

    pub(super) fn on_request(&mut self, sid: u32, end_stream: bool, fields: Fields) -> Step {
        let is_connect = fields.iter().any(|(n, v)| n == b":method" && v == b"CONNECT");
        let extended = is_connect && self.cfg.connect_protocol && fields.get(b":protocol").is_some();
        let kind = match (is_connect, extended) {
            (_, true) => MessageKind::ExtendedConnect,
            (true, false) => MessageKind::ConnectRequest,
            (false, false) => MessageKind::Request,
        };
        if let Err(e) = validate_fields(sid, kind, fields.iter()) {
            return self.stream_error(sid, e.code);
        }
        let Ok(content_length) = content_length(&fields) else {
            return self.stream_error(sid, ErrorCode::PROTOCOL_ERROR);
        };
        // What follows an extended CONNECT is no body, so it cannot have a length.
        if content_length.is_some_and(|n| extended || (end_stream && n != 0)) {
            return self.stream_error(sid, ErrorCode::PROTOCOL_ERROR);
        }
        self.opened = self.opened.saturating_add(1);
        if self.cfg.max_total_streams.is_some_and(|max| self.opened >= max) {
            // The stream that reaches the limit is served; the peer gets no more after it.
            self.go_away(ErrorCode::NO_ERROR);
        }
        let mut st = Stream::new(self.stream_window, self.peer_initial_window);
        st.state = if end_stream {
            State::HalfClosedRemote
        } else {
            State::Open
        };
        st.head_received = true;
        st.content_length = content_length;
        self.streams.insert(sid, st);
        self.events.push_back(Event::Request {
            stream: sid,
            headers: fields,
            end_stream,
        });
        Ok(())
    }

    pub(super) fn on_response(&mut self, sid: u32, end_stream: bool, fields: Fields) -> Step {
        if let Err(e) = validate_fields(sid, MessageKind::Response, fields.iter()) {
            return self.stream_error(sid, e.code);
        }
        let status = fields.get(b":status").and_then(status_code);
        // 101 does not exist in HTTP/2 (RFC 9113 8.6), and an interim head ends nothing.
        let Some(status) = status.filter(|&s| s != 101 && !(s < 200 && end_stream)) else {
            return self.stream_error(sid, ErrorCode::PROTOCOL_ERROR);
        };
        if status >= 200 {
            let Ok(length) = content_length(&fields) else {
                return self.stream_error(sid, ErrorCode::PROTOCOL_ERROR);
            };
            let Some(st) = self.streams.get_mut(&sid) else { return Ok(()) };
            let bodyless = st.head_request || matches!(status, 204 | 304);
            if end_stream && !bodyless && length.is_some_and(|n| n != 0) {
                return self.stream_error(sid, ErrorCode::PROTOCOL_ERROR);
            }
            st.head_received = true;
            st.content_length = if bodyless { Some(0) } else { length };
        }
        self.events.push_back(Event::Response { stream: sid, headers: fields, end_stream });
        if end_stream {
            self.end_remote(sid);
        }
        Ok(())
    }

    pub(super) fn on_trailers(&mut self, sid: u32, end_stream: bool, fields: Fields) -> Step {
        let Some(st) = self.streams.get(&sid) else {
            return self.stream_error(sid, ErrorCode::STREAM_CLOSED);
        };
        let (state, content_length, received) = (st.state, st.content_length, st.received);
        if state == State::HalfClosedRemote {
            return self.stream_error(sid, ErrorCode::STREAM_CLOSED);
        }
        if !end_stream {
            return self.stream_error(sid, ErrorCode::PROTOCOL_ERROR);
        }
        if let Err(e) = validate_fields(sid, MessageKind::Trailers, fields.iter()) {
            return self.stream_error(sid, e.code);
        }
        if content_length.is_some_and(|n| n != received) {
            return self.stream_error(sid, ErrorCode::PROTOCOL_ERROR);
        }
        self.events.push_back(Event::Trailers {
            stream: sid,
            headers: fields,
        });
        self.end_remote(sid);
        Ok(())
    }
}

/// A status code: three digits, 100 or more.
fn status_code(value: &[u8]) -> Option<u16> {
    let &[a @ b'1'..=b'9', b @ b'0'..=b'9', c @ b'0'..=b'9'] = value else { return None };
    Some(u16::from(a - b'0') * 100 + u16::from(b - b'0') * 10 + u16::from(c - b'0'))
}

/// `content-length` (RFC 9113 8.1.1): one value, or repeated identical values.
fn content_length(fields: &Fields) -> Result<Option<u64>, ()> {
    let mut found = None;
    for (_, value) in fields.iter().filter(|(n, _)| *n == b"content-length") {
        if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
            return Err(());
        }
        let parsed: u64 = std::str::from_utf8(value)
            .map_err(|_| ())?
            .parse()
            .map_err(|_| ())?;
        // Others keep it in a signed number.
        if i64::try_from(parsed).is_err() {
            return Err(());
        }
        match found {
            None => found = Some(parsed),
            Some(prev) if prev == parsed => {}
            Some(_) => return Err(()),
        }
    }
    Ok(found)
}
