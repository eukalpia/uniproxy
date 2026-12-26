//! Request streams: the frames of one message in their order (RFC 9114 sections 4.1, 7.2), the
//! content length (RFC 9114 section 4.1.2), and the end of the stream.
//!
//! A request stream carries one request (server side) or one exchange (client side: the
//! response, interim responses first). Frames are read as they arrive; content is passed on
//! as events and is not collected. Heads are collected up to the announced length, which is
//! checked before anything is stored, and decoded in `head.rs`.

use bytes::Bytes;

use super::Connection;
use super::fail::{Counter, Fail};
use super::streams::Slot;
use crate::error::{ConnError, ErrorCode};
use crate::event::Event;
use crate::frame::{self, Framer, Step};

/// Where a request stream is in its message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    /// The request head (server) or a response head (client) is awaited. On the client,
    /// interim heads keep the phase here.
    Head,
    /// Content (DATA) is expected, and then the trailers.
    Body,
    /// The trailers came: nothing but the end of the stream may follow.
    Trailers,
}

/// What the current frame's payload is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Frame {
    /// Unknown or reserved, or a frame whose payload is not needed: skipped.
    Skip,
    /// DATA: each piece is an event.
    Data,
    /// HEADERS: the payload is collected in `collect`.
    Collect,
}

/// The state of one request stream.
#[derive(Debug)]
pub(crate) struct Request {
    pub(super) framer: Framer,
    pub(super) frame: Frame,
    pub(super) phase: Phase,
    /// The peer may still send on the stream.
    pub(super) recv_open: bool,
    /// We may still send on the stream.
    pub(super) send_open: bool,
    /// Our request (client) or final response (server) head was sent.
    pub(super) head_sent: bool,
    /// The response has no content: it answers a HEAD, or has status 204 or 304 (RFC 9110
    /// section 6.4.1). Nothing is said about the content of the request.
    pub(super) no_content: bool,
    /// A 1xx head arrived before the final one (client side). DATA then is a message error.
    pub(super) interim_seen: bool,
    /// The announced content length of the message in the peer's direction, if any.
    pub(super) content_length: Option<u64>,
    /// Content bytes received so far, for the content-length check.
    pub(super) received: u64,
    /// An event with `end_stream` was already sent for this message.
    pub(super) end_emitted: bool,
    /// When this stream entered `Phase::Head` (monotonic ms from the caller).
    pub(super) head_since: u64,
    /// The field section of the HEADERS being collected, and its announced length, which is
    /// at most `max_header_block_bytes`.
    pub(super) collect: Vec<u8>,
    pub(super) collecting: usize,
}

impl Request {
    pub(crate) fn new(
        phase: Phase,
        recv_open: bool,
        send_open: bool,
        head_sent: bool,
        no_content: bool,
        head_since: u64,
    ) -> Self {
        Self {
            framer: Framer::default(),
            frame: Frame::Skip,
            phase,
            recv_open,
            send_open,
            head_sent,
            no_content,
            interim_seen: false,
            content_length: None,
            received: 0,
            end_emitted: false,
            head_since,
            collect: Vec::new(),
            collecting: 0,
        }
    }

    /// Both directions are over: the stream can be forgotten.
    pub(crate) fn is_done(&self) -> bool {
        !self.recv_open && !self.send_open
    }
}

impl Connection {
    /// Reads request stream bytes. The stream state is owned by the caller while it runs.
    pub(super) fn recv_request(
        &mut self,
        stream: u64,
        mut req: Box<Request>,
        data: &mut Bytes,
        fin: bool,
        now: u64,
    ) -> Result<(), ConnError> {
        let mut result = self.drive_request(stream, &mut req, data, fin, now);
        if result.is_ok() && fin && data.is_empty() {
            result = self.finish_request(stream, &mut req);
        }
        let failed = match result {
            Ok(()) => {
                self.keep(stream, req);
                return Ok(());
            }
            Err(failed) => failed,
        };
        data.clear(); // nobody waits for the rest
        match failed {
            Fail::Conn(code, reason) => Err(self.fail(code, reason)),
            Fail::Stream(code) => {
                // The application has not heard of a stream whose request head was not
                // accepted, so it is not told.
                let notify = !(self.role_is_server() && req.phase == Phase::Head);
                self.stream_error(stream, &req, code, notify, now)
            }
            Fail::TooLarge => self.answer_too_large(stream, &mut req, now),
        }
    }

    /// Puts a request back into `streams`, unless nothing more is to come of it: both ways are over, or we have
    /// said everything and the trailers have come. After these there is only the end of the stream, for which
    /// nobody waits (RFC 9114 section 4.1).
    pub(super) fn keep(&mut self, stream: u64, req: Box<Request>) {
        if req.is_done() || (!req.send_open && req.end_emitted) {
            self.cancel(stream, &req, ErrorCode::H3_NO_ERROR);
        } else {
            self.streams.insert(stream, Slot::Request(req));
        }
    }

    fn role_is_server(&self) -> bool {
        self.role == super::Role::Server
    }

    /// Takes frames from `input` while there is room for their events. The end of a frame, which
    /// needs no more input, is always taken: the end of the stream may stand right after it.
    fn drive_request(
        &mut self,
        stream: u64,
        req: &mut Request,
        input: &mut Bytes,
        fin: bool,
        now: u64,
    ) -> Result<(), Fail> {
        while !self.is_full() || input.is_empty() {
            let Some(step) = req.framer.step(input) else {
                break;
            };
            let last = fin && input.is_empty();
            match step {
                Step::Header { ftype, len } => self.request_frame_start(req, ftype, len, now)?,
                Step::Payload(bytes) => {
                    let frame_done = req.framer.payload_remaining().is_none();
                    self.request_payload(stream, req, bytes, last && frame_done)?;
                }
                Step::End => self.request_frame_end(stream, req, last)?,
            }
        }
        Ok(())
    }

    /// A frame header on a request stream: decides what the frame may be here.
    fn request_frame_start(&mut self, req: &mut Request, ftype: u64, len: u64, now: u64) -> Result<(), Fail> {
        if len == 0 && !self.within(Counter::Empty, now) {
            return Err(Fail::Conn(ErrorCode::H3_EXCESSIVE_LOAD, "too many empty frames"));
        }
        req.frame = match ftype {
            frame::HEADERS => {
                if req.phase == Phase::Trailers {
                    return Err(Fail::Conn(ErrorCode::H3_FRAME_UNEXPECTED, "HEADERS after the trailers"));
                }
                // The announced length is checked before a byte is stored.
                let len = usize::try_from(len).unwrap_or(usize::MAX);
                if len > self.cfg.max_header_block_bytes {
                    return Err(self.too_large(req));
                }
                if self.collecting + len > self.cfg.max_collected_bytes {
                    // A request that was rejected may be sent again; one that somebody has seen may not
                    // (RFC 9114 section 4.1.1).
                    let unseen = self.role_is_server() && req.phase == Phase::Head;
                    return Err(Fail::Stream(if unseen { ErrorCode::H3_REQUEST_REJECTED } else { ErrorCode::H3_REQUEST_CANCELLED }));
                }
                self.collecting += len;
                req.collecting = len;
                req.collect.clear();
                Frame::Collect
            }
            frame::DATA => {
                match req.phase {
                    Phase::Head if req.interim_seen => {
                        return Err(Fail::Stream(ErrorCode::H3_MESSAGE_ERROR));
                    }
                    Phase::Head => {
                        return Err(Fail::Conn(ErrorCode::H3_FRAME_UNEXPECTED, "DATA before HEADERS"));
                    }
                    Phase::Trailers => {
                        return Err(Fail::Conn(ErrorCode::H3_FRAME_UNEXPECTED, "DATA after the trailers"));
                    }
                    Phase::Body => {}
                }
                if req.no_content && len > 0 && !self.role_is_server() {
                    return Err(Fail::Stream(ErrorCode::H3_MESSAGE_ERROR));
                }
                Frame::Data
            }
            // Servers do not receive PUSH_PROMISE (RFC 9114 section 7.2.5). A client gets it
            // only for a push, which was not allowed.
            frame::PUSH_PROMISE => {
                return Err(Fail::Conn(
                    if self.role_is_server() {
                        ErrorCode::H3_FRAME_UNEXPECTED
                    } else {
                        ErrorCode::H3_ID_ERROR
                    },
                    "PUSH_PROMISE without a push that was allowed",
                ));
            }
            // Control frames have no place on a request stream (RFC 9114 table 1).
            frame::CANCEL_PUSH | frame::SETTINGS | frame::GOAWAY | frame::MAX_PUSH_ID => {
                return Err(Fail::Conn(ErrorCode::H3_FRAME_UNEXPECTED, "control frame on a request stream"));
            }
            t if frame::is_reserved_from_h2(t) => {
                return Err(Fail::Conn(ErrorCode::H3_FRAME_UNEXPECTED, "reserved frame type"));
            }
            // Unknown and GREASE types are skipped (RFC 9114 section 9).
            _ => {
                if !self.within(Counter::Unknown, now) {
                    return Err(Fail::Conn(ErrorCode::H3_EXCESSIVE_LOAD, "too many unknown frames"));
                }
                Frame::Skip
            }
        };
        Ok(())
    }

    /// What becomes of a message whose field section is too large for us.
    pub(super) fn too_large(&self, req: &Request) -> Fail {
        if self.role_is_server() && req.phase == Phase::Head {
            Fail::TooLarge
        } else {
            Fail::Stream(ErrorCode::H3_MESSAGE_ERROR)
        }
    }

    fn request_payload(&mut self, stream: u64, req: &mut Request, bytes: Bytes, last_of_stream: bool) -> Result<(), Fail> {
        match req.frame {
            Frame::Skip => Ok(()),
            Frame::Collect => {
                req.collect.extend_from_slice(&bytes);
                Ok(())
            }
            Frame::Data => {
                req.received += bytes.len() as u64;
                if req.content_length.is_some_and(|n| req.received > n) {
                    return Err(Fail::Stream(ErrorCode::H3_MESSAGE_ERROR));
                }
                // The end is reported here only when the length is already right: no
                // later bytes can change that.
                let end = last_of_stream && req.content_length.is_none_or(|n| n == req.received);
                req.end_emitted |= end;
                self.events.push_back(Event::Data {
                    stream,
                    data: bytes,
                    end_stream: end,
                });
                Ok(())
            }
        }
    }

    fn request_frame_end(&mut self, stream: u64, req: &mut Request, last: bool) -> Result<(), Fail> {
        let finished = std::mem::replace(&mut req.frame, Frame::Skip);
        if finished == Frame::Collect {
            self.collecting -= std::mem::take(&mut req.collecting);
            self.request_head(stream, req, last)?;
        }
        Ok(())
    }

    /// The peer's stream ended. Checks that the message is complete.
    fn finish_request(&mut self, stream: u64, req: &mut Request) -> Result<(), Fail> {
        if !req.framer.at_boundary() {
            // RFC 9114 section 7.1: a stream that ends inside a frame is a connection error.
            return Err(Fail::Conn(ErrorCode::H3_FRAME_ERROR, "stream ended inside a frame"));
        }
        req.recv_open = false;
        match req.phase {
            // No head at all, or only interim ones (RFC 9114 sections 4.1 and 4.1.2).
            Phase::Head if self.role_is_server() => Err(Fail::Stream(ErrorCode::H3_REQUEST_INCOMPLETE)),
            Phase::Head => Err(Fail::Stream(ErrorCode::H3_MESSAGE_ERROR)),
            Phase::Body => {
                if req.content_length.is_some_and(|n| n != req.received) {
                    return Err(Fail::Stream(ErrorCode::H3_MESSAGE_ERROR));
                }
                if !req.end_emitted {
                    req.end_emitted = true;
                    self.events.push_back(Event::Data {
                        stream,
                        data: Bytes::new(),
                        end_stream: true,
                    });
                }
                Ok(())
            }
            Phase::Trailers => Ok(()),
        }
    }
}
