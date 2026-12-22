//! Frames from the peer, except header blocks: SETTINGS, PING, WINDOW_UPDATE, RST_STREAM, DATA.

use super::*;

impl Connection {
    pub(super) fn dispatch(&mut self, f: Frame<'_>) -> Step {
        if self.block.is_some() && !matches!(f, Frame::Continuation { .. }) {
            return Err(self.fail(ErrorCode::PROTOCOL_ERROR, "frame inside a header block"));
        }
        if self.phase == Phase::FirstSettings && !matches!(f, Frame::Settings { ack: false, .. }) {
            return Err(self.fail(ErrorCode::PROTOCOL_ERROR, "first frame must be SETTINGS"));
        }
        match f {
            Frame::Data {
                stream_id,
                end_stream,
                data,
                flow_len,
            } => self.on_data(stream_id, end_stream, data, flow_len),
            Frame::Headers {
                stream_id,
                end_stream,
                end_headers,
                priority,
                block,
            } => {
                if priority.is_some() {
                    self.count_priority()?;
                }
                if block.is_empty() && !end_stream {
                    self.count_empty()?;
                }
                self.start_block(stream_id, end_stream, block, end_headers)
            }
            Frame::Continuation {
                stream_id,
                end_headers,
                block,
            } => self.on_continuation(stream_id, end_headers, block),
            Frame::Priority { .. } => self.count_priority(),
            Frame::RstStream { stream_id, code } => self.on_rst(stream_id, code),
            Frame::Settings { ack, settings } => {
                if ack {
                    self.on_settings_ack()
                } else {
                    self.on_settings(settings)
                }
            }
            Frame::PushPromise { .. } => {
                Err(self.fail(ErrorCode::PROTOCOL_ERROR, "PUSH_PROMISE from a client"))
            }
            Frame::Ping { ack, opaque } => self.on_ping(ack, opaque),
            Frame::GoAway {
                last_stream_id,
                code,
                ..
            } => {
                self.events.push_back(Event::GoAway {
                    last_stream_id,
                    code,
                });
                Ok(())
            }
            Frame::WindowUpdate {
                stream_id,
                increment,
            } => self.on_window_update(stream_id, increment),
            Frame::Unknown { .. } => Ok(()),
        }
    }

    pub(super) fn on_settings(&mut self, settings: frame::Settings<'_>) -> Step {
        self.phase = Phase::Running;
        if self
            .settings_frames
            .hit(self.last_now, self.cfg.abuse.window_ms)
            > self.cfg.abuse.settings_per_window
        {
            return Err(self.fail(ErrorCode::ENHANCE_YOUR_CALM, "SETTINGS flood"));
        }
        for (id, value) in settings.iter() {
            match id {
                setting_id::HEADER_TABLE_SIZE => {
                    self.encoder.set_table_size_limit(value as usize);
                }
                setting_id::INITIAL_WINDOW_SIZE => {
                    let delta = i64::from(value) - self.peer_initial_window;
                    self.peer_initial_window = i64::from(value);
                    let mut overflow = false;
                    for st in self.streams.values_mut() {
                        st.send_window += delta;
                        overflow |= st.send_window > i64::from(MAX_WINDOW_SIZE);
                    }
                    if overflow {
                        return Err(self.fail(
                            ErrorCode::FLOW_CONTROL_ERROR,
                            "initial window change overflows a stream window",
                        ));
                    }
                    self.wake_blocked();
                }
                setting_id::MAX_FRAME_SIZE => self.peer_max_frame = value,
                setting_id::MAX_HEADER_LIST_SIZE => self.peer_max_header_list = Some(value),
                _ => {}
            }
        }
        let mut f = Vec::new();
        encoded(frame::encode_settings_ack(&mut f));
        self.push_out(&f);
        Ok(())
    }

    pub(super) fn on_settings_ack(&mut self) -> Step {
        let Some(entry) = self.unacked.pop_front() else {
            return Err(self.fail(ErrorCode::PROTOCOL_ERROR, "SETTINGS ACK without SETTINGS"));
        };
        if let Some(size) = entry {
            let size = size as usize;
            if size < self.decoder_limit {
                self.expect_table_update = true;
            }
            self.decoder_limit = size;
            self.decoder.set_table_size_limit(size);
        }
        self.settings_since = if self.unacked.is_empty() {
            None
        } else {
            Some(self.last_now)
        };
        Ok(())
    }

    pub(super) fn on_ping(&mut self, ack: bool, opaque: [u8; 8]) -> Step {
        if ack {
            if opaque == GRACEFUL_OPAQUE && self.shutdown == Shutdown::GracefulPending {
                self.shutdown = Shutdown::Graceful { last: self.highest };
                self.write_goaway(self.highest, ErrorCode::NO_ERROR);
            }
            return Ok(());
        }
        if self.pings.hit(self.last_now, self.cfg.abuse.window_ms) > self.cfg.abuse.pings_per_window
        {
            return Err(self.fail(ErrorCode::ENHANCE_YOUR_CALM, "PING flood"));
        }
        encoded(frame::encode_ping(&mut self.out, true, opaque));
        Ok(())
    }

    pub(super) fn on_window_update(&mut self, sid: u32, increment: u32) -> Step {
        if sid == 0 {
            self.send_window += i64::from(increment);
            if self.send_window > i64::from(MAX_WINDOW_SIZE) {
                return Err(self.fail(ErrorCode::FLOW_CONTROL_ERROR, "connection window overflow"));
            }
            self.wake_blocked();
            return Ok(());
        }
        if let Some(st) = self.streams.get_mut(&sid) {
            st.send_window += i64::from(increment);
            if st.send_window > i64::from(MAX_WINDOW_SIZE) {
                return self.stream_error(sid, ErrorCode::FLOW_CONTROL_ERROR);
            }
            self.wake_stream(sid);
            return Ok(());
        }
        if sid > self.highest {
            return Err(self.fail(ErrorCode::PROTOCOL_ERROR, "WINDOW_UPDATE on idle stream"));
        }
        if self.is_tombstone(sid) {
            return Ok(());
        }
        self.glitch()
    }

    pub(super) fn on_rst(&mut self, sid: u32, code: ErrorCode) -> Step {
        if self
            .peer_resets
            .hit(self.last_now, self.cfg.abuse.window_ms)
            > self.cfg.abuse.peer_resets_per_window
        {
            return Err(self.fail(ErrorCode::ENHANCE_YOUR_CALM, "RST_STREAM flood"));
        }
        if self.streams.remove(&sid).is_some() {
            self.tombstone(sid);
            self.events.push_back(Event::Reset {
                stream: sid,
                code,
                by_peer: true,
            });
            return Ok(());
        }
        if sid > self.highest {
            return Err(self.fail(ErrorCode::PROTOCOL_ERROR, "RST_STREAM on idle stream"));
        }
        if self.is_tombstone(sid) {
            return Ok(());
        }
        self.glitch()
    }

    pub(super) fn on_data(&mut self, sid: u32, end_stream: bool, data: &[u8], flow_len: u32) -> Step {
        let flow = i64::from(flow_len);
        self.recv_window -= flow;
        if self.recv_window < 0 {
            return Err(self.fail(ErrorCode::FLOW_CONTROL_ERROR, "connection window exceeded"));
        }
        if data.is_empty() && !end_stream {
            self.count_empty()?;
        }
        let state = match self.streams.get(&sid) {
            Some(st) => st.state,
            None => {
                if sid > self.highest {
                    return Err(self.fail(ErrorCode::PROTOCOL_ERROR, "DATA on idle stream"));
                }
                // Closed or reset: the bytes are discarded, their credit returned.
                self.release(None, flow_len);
                if self.is_tombstone(sid) {
                    return Ok(());
                }
                return Err(self.fail(ErrorCode::STREAM_CLOSED, "DATA after END_STREAM"));
            }
        };
        if state == State::HalfClosedRemote {
            self.release(None, flow_len);
            return self.stream_error(sid, ErrorCode::STREAM_CLOSED);
        }

        let st = self.streams.get_mut(&sid).expect("checked above");
        st.recv_window -= flow;
        let window_ok = st.recv_window >= 0;
        st.received += data.len() as u64;
        let length_ok = match st.content_length {
            Some(n) => st.received <= n && (!end_stream || st.received == n),
            None => true,
        };
        if !window_ok || !length_ok {
            self.release(None, flow_len);
            let code = ErrorCode::PROTOCOL_ERROR;
            let code = if window_ok {
                code
            } else {
                ErrorCode::FLOW_CONTROL_ERROR
            };
            return self.stream_error(sid, code);
        }

        // Padding is consumed now, the data when the application says so.
        let padding = flow_len - data.len() as u32;
        self.release(Some(sid), padding);
        self.events.push_back(Event::Data { stream: sid, data: data.to_vec(), end_stream });
        if end_stream {
            self.end_client_side(sid);
        }
        Ok(())
    }
}
