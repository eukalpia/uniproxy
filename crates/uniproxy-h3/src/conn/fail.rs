//! Failures inside the machine, the counted abuse limits, and the resets it sends.

use bytes::Bytes;

use super::Connection;
use super::request::Request;
use crate::error::{ConnError, ErrorCode};
use crate::event::{Event, Output};
use uniproxy_h2::window::WindowCounter;

/// What a failed step asks for: the whole connection, or one stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fail {
    Conn(ErrorCode, &'static str),
    Stream(ErrorCode),
    /// The head of a request is too large: it is answered with a 431 (RFC 9114 section 4.2.2).
    TooLarge,
}

impl From<(ErrorCode, &'static str)> for Fail {
    fn from((code, reason): (ErrorCode, &'static str)) -> Self {
        Fail::Conn(code, reason)
    }
}

/// The counted events. Each has its own limit in `AbuseLimits`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Counter {
    PeerResets,
    OwnResets,
    Control,
    Empty,
    Unknown,
    UnknownStreams,
}

impl Connection {
    /// Counts one event of `which` at `now` and tells whether the count is still within its
    /// limit. A `false` means the connection must close with H3_EXCESSIVE_LOAD.
    pub(super) fn within(&mut self, which: Counter, now: u64) -> bool {
        let a = &self.cfg.abuse;
        let (counter, limit): (&mut WindowCounter, u32) = match which {
            Counter::PeerResets => (&mut self.peer_resets, a.peer_resets_per_window),
            Counter::OwnResets => (&mut self.own_resets, a.own_resets_per_window),
            Counter::Control => (&mut self.control_frames, a.control_frames_per_window),
            Counter::Empty => (&mut self.empty_frames, a.empty_frames_per_window),
            Counter::Unknown => (&mut self.unknown_frames, a.unknown_frames_per_window),
            Counter::UnknownStreams => (&mut self.unknown_streams, a.unknown_streams_per_window),
        };
        counter.hit(now, a.window_ms) <= limit
    }

    /// Counts something against the protocol that the connection survives. At 3/4 of the
    /// threshold the peer hears that no more requests are taken; at the threshold the connection
    /// closes.
    fn glitch(&mut self) -> Result<(), ConnError> {
        self.glitches = self.glitches.saturating_add(1);
        let (so_far, most) = (u64::from(self.glitches), u64::from(self.cfg.abuse.glitches_threshold));
        if self.forgives {
            return Ok(());
        }
        if so_far >= most {
            return Err(self.shut(ErrorCode::H3_EXCESSIVE_LOAD, "glitch threshold reached"));
        }
        if so_far * 4 >= most * 3 {
            self.begin_shutdown();
            self.complete_shutdown();
        }
        Ok(())
    }

    /// Closes the connection for something the peer has done, which is a glitch, too.
    pub(super) fn fail(&mut self, code: ErrorCode, reason: &'static str) -> ConnError {
        if self.closed.is_none() {
            self.glitches = self.glitches.saturating_add(1);
        }
        self.shut(code, reason)
    }

    /// Closes the connection. Queues one event and one CONNECTION_CLOSE; a second failure
    /// returns the first one again.
    fn shut(&mut self, code: ErrorCode, reason: &'static str) -> ConnError {
        if let Some(e) = self.closed {
            return e;
        }
        let e = ConnError { code, reason };
        self.closed = Some(e);
        self.events.push_back(Event::ConnectionError { code, reason });
        self.out.push_back(Output::Close { code, reason });
        e
    }

    /// Turns a failure of the connection as a whole into its error.
    pub(super) fn fail_with(&mut self, f: Fail) -> ConnError {
        match f {
            Fail::Conn(code, reason) => self.fail(code, reason),
            // The others come only from code that has a stream: a bug, closed as an internal
            // error rather than a panic.
            Fail::Stream(_) | Fail::TooLarge => self.fail(ErrorCode::H3_INTERNAL_ERROR, "stream error without a stream"),
        }
    }

    /// Forgets a request that the caller has taken out of `streams`.
    pub(super) fn forget(&mut self, stream: u64, req: &Request) {
        self.open_requests = self.open_requests.saturating_sub(1);
        self.collecting = self.collecting.saturating_sub(req.collecting);
        self.tombstone(stream);
    }

    /// Ends those directions of a request that are still open, and forgets it (RFC 9114 section
    /// 4.1.1). The caller has taken it out of `streams`.
    pub(super) fn cancel(&mut self, stream: u64, req: &Request, code: ErrorCode) {
        if req.send_open {
            self.out.push_back(Output::Reset { stream, code });
        }
        if req.recv_open {
            self.out.push_back(Output::StopSending { stream, code });
        }
        self.forget(stream, req);
    }

    /// A stream error caused by the peer's input: counted, then the stream is cancelled.
    /// `notify` says whether the application knows the stream.
    pub(super) fn stream_error(
        &mut self,
        stream: u64,
        req: &Request,
        code: ErrorCode,
        notify: bool,
        now: u64,
    ) -> Result<(), ConnError> {
        if !self.within(Counter::OwnResets, now) {
            return Err(self.fail(ErrorCode::H3_EXCESSIVE_LOAD, "too many resets by this side"));
        }
        if notify {
            self.events.push_back(Event::Reset {
                stream,
                code,
                by_peer: false,
            });
        }
        self.cancel(stream, req, code);
        self.glitch()
    }

    /// Answers a request whose head is too large, which the application never sees. A refusal
    /// would tell the client that it may send the same again.
    pub(super) fn answer_too_large(&mut self, stream: u64, req: &mut Request, now: u64) -> Result<(), ConnError> {
        if !self.within(Counter::OwnResets, now) {
            return Err(self.fail(ErrorCode::H3_EXCESSIVE_LOAD, "too many heads that are too large"));
        }
        self.write_head(stream, &[(b":status", b"431")], true);
        req.send_open = false;
        self.cancel(stream, req, ErrorCode::H3_NO_ERROR);
        self.glitch()
    }

    /// The peer has given up a stream: counted. `false` closes the connection.
    pub(super) fn count_given_up(&mut self, now: u64) -> Result<(), ConnError> {
        if self.within(Counter::PeerResets, now) {
            return Ok(());
        }
        Err(self.fail(ErrorCode::H3_EXCESSIVE_LOAD, "too many resets by the peer"))
    }

    /// Queues bytes for a stream.
    pub(super) fn push_data(&mut self, stream: u64, data: Vec<u8>, fin: bool) {
        self.out_bytes += data.len();
        self.out.push_back(Output::Data { stream, data: Bytes::from(data), fin });
    }

    /// Refuses a new request stream without the application seeing it: RESET_STREAM and
    /// STOP_SENDING, and the id is remembered.
    pub(super) fn refuse(&mut self, stream: u64, code: ErrorCode, now: u64) -> Result<(), ConnError> {
        if !self.within(Counter::OwnResets, now) {
            return Err(self.fail(ErrorCode::H3_EXCESSIVE_LOAD, "too many refusals"));
        }
        self.out.push_back(Output::Reset { stream, code });
        self.out.push_back(Output::StopSending { stream, code });
        self.tombstone(stream);
        Ok(())
    }
}
