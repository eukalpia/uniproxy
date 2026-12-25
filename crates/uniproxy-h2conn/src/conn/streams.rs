//! The stream table: states, tombstones, refusals, and the errors and abuse counters.

use super::*;

impl Connection {
    /// The peer will send no more on `sid`. A stream both sides have finished
    /// leaves the table; no tombstone is needed for a normal close.
    pub(super) fn end_remote(&mut self, sid: u32) {
        let Some(state) = self.streams.get(&sid).map(|st| st.state) else {
            return;
        };
        match state {
            State::Open => self.set_state(sid, State::HalfClosedRemote),
            State::HalfClosedLocal => {
                self.streams.remove(&sid);
            }
            State::HalfClosedRemote => {}
        }
    }

    /// We will send no more on `sid`.
    pub(super) fn end_local(&mut self, sid: u32) {
        let Some(state) = self.streams.get(&sid).map(|st| st.state) else {
            return;
        };
        match state {
            State::Open => self.set_state(sid, State::HalfClosedLocal),
            State::HalfClosedRemote => {
                self.streams.remove(&sid);
            }
            State::HalfClosedLocal => {}
        }
    }

    pub(super) fn set_state(&mut self, sid: u32, state: State) {
        if let Some(st) = self.streams.get_mut(&sid) {
            st.state = state;
        }
    }

    /// Resets a stream because of an error we detected. The stream gets a
    /// tombstone, the reset counts toward the own-reset limit, and the error is a glitch.
    pub(super) fn stream_error(&mut self, sid: u32, code: ErrorCode) -> Step {
        let existed = self.streams.remove(&sid).is_some();
        self.tombstone(sid, false);
        self.write_rst(sid, code);
        if existed {
            self.events.push_back(Event::Reset {
                stream: sid,
                code,
                by_peer: false,
            });
        }
        if self.own_resets.hit(self.last_now, self.cfg.abuse.window_ms)
            > self.cfg.abuse.own_resets_per_window
        {
            return Err(self.fail(ErrorCode::ENHANCE_YOUR_CALM, "too many resets from errors"));
        }
        self.glitch()
    }

    pub(super) fn refuse(&mut self, sid: u32, after_shutdown: bool) -> Step {
        self.tombstone(sid, false);
        self.write_rst(sid, ErrorCode::REFUSED_STREAM);
        if !after_shutdown {
            return self.glitch();
        }
        if self.own_resets.hit(self.last_now, self.cfg.abuse.window_ms)
            > self.cfg.abuse.own_resets_per_window
        {
            return Err(self.fail(
                ErrorCode::ENHANCE_YOUR_CALM,
                "too many streams after GOAWAY",
            ));
        }
        Ok(())
    }

    /// Whether the stream was reset, and if so, whether by the peer.
    pub(super) fn tombstone_of(&self, sid: u32) -> Option<bool> {
        self.tombstones.iter().find(|(id, _)| *id == sid).map(|(_, by_peer)| *by_peer)
    }

    pub(super) fn tombstone(&mut self, sid: u32, by_peer: bool) {
        if self.tombstones.len() == TOMBSTONES {
            self.tombstones.pop_front();
        }
        self.tombstones.push_back((sid, by_peer));
    }

    /// A frame has come for a stream that was reset. It may have crossed our reset on its way; who has
    /// reset it himself knows better (RFC 9113 section 5.1).
    pub(super) fn after_reset(&mut self, by_peer: bool) -> Step {
        if by_peer { self.glitch() } else { Ok(()) }
    }

    /// Counts an event against the protocol that the connection survives. At 3/4 of the
    /// threshold the connection sends a graceful GOAWAY and refuses new streams. At the
    /// threshold it closes.
    pub(super) fn glitch(&mut self) -> Step {
        self.glitches = self.glitches.saturating_add(1);
        let threshold = u64::from(self.cfg.abuse.glitches_threshold);
        if u64::from(self.glitches) >= threshold {
            return Err(self.shut(ErrorCode::ENHANCE_YOUR_CALM, "glitch threshold reached"));
        }
        if u64::from(self.glitches) * 4 >= threshold * 3 && self.shutdown == Shutdown::Running {
            let last = self.goaway_last();
            self.shutdown = Shutdown::Graceful { last };
            self.write_goaway(last, ErrorCode::NO_ERROR);
        }
        Ok(())
    }

    pub(super) fn count_empty(&mut self) -> Step {
        if self
            .empty_frames
            .hit(self.last_now, self.cfg.abuse.window_ms)
            > self.cfg.abuse.empty_frames_per_window
        {
            return Err(self.fail(ErrorCode::ENHANCE_YOUR_CALM, "empty frame flood"));
        }
        Ok(())
    }

    pub(super) fn count_priority(&mut self) -> Step {
        if self
            .priority_frames
            .hit(self.last_now, self.cfg.abuse.window_ms)
            > self.cfg.abuse.priority_per_window
        {
            return Err(self.fail(ErrorCode::ENHANCE_YOUR_CALM, "PRIORITY flood"));
        }
        Ok(())
    }

    /// The last-stream-id for a GOAWAY that is not the first one: the last stream of the peer
    /// that we handle. After a graceful shutdown it must not grow past the id already
    /// announced. Servers open no streams, so a client always says 0.
    pub(super) fn goaway_last(&self) -> u32 {
        match (self.role, self.shutdown) {
            (Role::Client, _) => 0,
            (Role::Server, Shutdown::Graceful { last }) => last,
            (Role::Server, Shutdown::Running | Shutdown::GracefulPending) => self.highest,
        }
    }

    /// Closes the connection with `code` for something the peer has done, which is a glitch, too.
    pub(super) fn fail(&mut self, code: ErrorCode, reason: &'static str) -> ConnError {
        if self.closed.is_none() {
            self.glitches = self.glitches.saturating_add(1);
        }
        self.shut(code, reason)
    }

    /// Closes the connection with `code`: one GOAWAY, then nothing more is sent.
    fn shut(&mut self, code: ErrorCode, reason: &'static str) -> ConnError {
        if self.closed.is_none() {
            let last = self.goaway_last();
            self.write_goaway(last, code);
            self.closed = Some(code);
            self.block = None;
        }
        ConnError { code, reason }
    }
}
