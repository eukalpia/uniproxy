//! What the transport tells the machine: bytes of a stream, a reset, a stop. Routes the bytes to
//! the stream's state, and opens the state of a peer stream from its type.

use bytes::Bytes;

use super::Connection;
use super::fail::Counter;
use super::request::{Phase, Request};
use super::streams::{Slot, is_uni};
use crate::error::{ConnError, ErrorCode};
use crate::event::{Event, Output};
use crate::qpack::{DecoderStream, encoder_stream_bytes_ok};
use crate::varint::VarintReader;

/// Stream types of unidirectional streams (RFC 9114 section 6.2, RFC 9204 section 4.2).
const TYPE_CONTROL: u64 = 0x00;
const TYPE_PUSH: u64 = 0x01;
const TYPE_QPACK_ENCODER: u64 = 0x02;
const TYPE_QPACK_DECODER: u64 = 0x03;

impl Connection {
    /// Bytes arrived on `stream`, which are taken out of `data`; `fin` says the stream ends after
    /// them. If some are left, the events are full: take these, and call again with the rest
    /// and the same `fin`.
    ///
    /// The first call for a stream opens it, also without bytes. It must come before
    /// [`Connection::on_reset`] and [`Connection::on_stop_sending`] for that stream: what these name
    /// and nobody has opened is taken for one that is over.
    pub fn recv(&mut self, stream: u64, data: &mut Bytes, fin: bool, now_ms: u64) -> Result<(), ConnError> {
        if let Some(e) = self.closed {
            return Err(e);
        }
        if self.is_full() && !data.is_empty() {
            return Ok(());
        }
        if is_uni(stream) {
            if self.is_ours(stream) {
                return Err(self.fail(
                    ErrorCode::H3_INTERNAL_ERROR,
                    "bytes on a unidirectional stream this side sends",
                ));
            }
            return self.recv_uni(stream, data, fin, now_ms);
        }
        if let Some(slot) = self.streams.remove(&stream) {
            return match slot {
                Slot::Request(req) => self.recv_request(stream, req, data, fin, now_ms),
                other => {
                    self.streams.insert(stream, other);
                    Err(self.fail(
                        ErrorCode::H3_INTERNAL_ERROR,
                        "a bidirectional id is held as unidirectional",
                    ))
                }
            };
        }
        if self.tombstones.contains(&stream) {
            data.clear();
            return Ok(());
        }
        if self.is_ours(stream) {
            // Our own request stream: a response for a request we sent. Ids we never opened
            // cannot carry data; ones we opened and closed are dropped.
            let never_opened = self.role == super::Role::Server || stream >= self.next_request;
            if never_opened {
                return Err(self.fail(
                    ErrorCode::H3_ID_ERROR,
                    "data on a request stream this side has not opened",
                ));
            }
            data.clear();
            return Ok(());
        }
        match self.role {
            super::Role::Client => Err(self.fail(
                ErrorCode::H3_STREAM_CREATION_ERROR,
                "the server opened a bidirectional stream",
            )),
            super::Role::Server => self.open_peer_request(stream, data, fin, now_ms),
        }
    }

    /// A request stream the client opened for the first time.
    fn open_peer_request(
        &mut self,
        stream: u64,
        data: &mut Bytes,
        fin: bool,
        now: u64,
    ) -> Result<(), ConnError> {
        let refused = self.shutdown_refuses(stream) || self.open_requests >= self.cfg.max_request_streams;
        if refused {
            data.clear();
            return self.refuse(stream, ErrorCode::H3_REQUEST_REJECTED, now);
        }
        self.open_requests += 1;
        self.last_accepted = Some(self.last_accepted.map_or(stream, |l| l.max(stream)));
        self.accepted = self.accepted.saturating_add(1);
        if self.cfg.max_total_streams.is_some_and(|most| self.accepted >= most) {
            // A request with a lower id may be on its way still: it is taken, too.
            self.begin_shutdown();
            self.complete_shutdown();
        }
        let req = Box::new(Request::new(Phase::Head, true, true, false, false, now));
        self.recv_request(stream, req, data, fin, now)
    }

    /// The first GOAWAY of a shutdown refuses every id from its value up (RFC 9114 section 5.2).
    fn shutdown_refuses(&self, stream: u64) -> bool {
        self.our_goaway.is_some_and(|goaway| stream >= goaway)
    }

    /// A unidirectional stream: its type comes first, then what the type carries.
    fn recv_uni(&mut self, stream: u64, data: &mut Bytes, fin: bool, now: u64) -> Result<(), ConnError> {
        let mut reader = match self.streams.remove(&stream) {
            None if self.tombstones.contains(&stream) => {
                data.clear();
                return Ok(());
            }
            None => VarintReader::default(),
            Some(Slot::Pending(reader)) => reader,
            // The type is known: the stream's own state takes the bytes.
            Some(other) => return self.continue_uni(stream, other, data, fin, now),
        };
        match reader.read(data) {
            Some(stream_type) => self.start_uni(stream, stream_type, data, fin, now),
            None if fin => self.ended_without_type(stream, now),
            None => {
                self.streams.insert(stream, Slot::Pending(reader));
                Ok(())
            }
        }
    }

    /// A unidirectional stream that ended before its type is allowed (RFC 9114 section 6.2). There is nothing to
    /// act on, but it has cost as much as one of an unknown type.
    fn ended_without_type(&mut self, stream: u64, now: u64) -> Result<(), ConnError> {
        if !self.within(Counter::UnknownStreams, now) {
            return Err(self.fail(ErrorCode::H3_EXCESSIVE_LOAD, "too many streams without a type"));
        }
        self.tombstone(stream);
        Ok(())
    }

    /// Opens the state of a unidirectional stream of known type and passes it `rest`.
    fn start_uni(
        &mut self,
        stream: u64,
        stream_type: u64,
        rest: &mut Bytes,
        fin: bool,
        now: u64,
    ) -> Result<(), ConnError> {
        match stream_type {
            TYPE_CONTROL => {
                if self.peer_control.is_some() {
                    return Err(self.fail(ErrorCode::H3_STREAM_CREATION_ERROR, "second control stream"));
                }
                self.peer_control = Some(stream);
                let slot = Slot::Control(Box::default());
                self.continue_uni(stream, slot, rest, fin, now)
            }
            TYPE_PUSH => Err(match self.role {
                // A client never opens a push stream (RFC 9114 section 6.2.2).
                super::Role::Server => {
                    self.fail(ErrorCode::H3_STREAM_CREATION_ERROR, "push stream from a client")
                }
                // No MAX_PUSH_ID was sent, so no push id is allowed (RFC 9114 section 4.6).
                super::Role::Client => self.fail(ErrorCode::H3_ID_ERROR, "push stream without MAX_PUSH_ID"),
            }),
            TYPE_QPACK_ENCODER => {
                if self.peer_encoder.is_some() {
                    return Err(self.fail(ErrorCode::H3_STREAM_CREATION_ERROR, "second QPACK encoder stream"));
                }
                self.peer_encoder = Some(stream);
                self.continue_uni(stream, Slot::Encoder, rest, fin, now)
            }
            TYPE_QPACK_DECODER => {
                if self.peer_decoder.is_some() {
                    return Err(self.fail(ErrorCode::H3_STREAM_CREATION_ERROR, "second QPACK decoder stream"));
                }
                self.peer_decoder = Some(stream);
                self.continue_uni(stream, Slot::Decoder(DecoderStream::default()), rest, fin, now)
            }
            _ => {
                // Unknown and reserved types are stopped and never buffered (RFC 9114 section 6.2).
                if !self.within(Counter::UnknownStreams, now) {
                    return Err(self.fail(ErrorCode::H3_EXCESSIVE_LOAD, "too many unknown streams"));
                }
                self.out.push_back(Output::StopSending {
                    stream,
                    code: ErrorCode::H3_STREAM_CREATION_ERROR,
                });
                self.tombstone(stream);
                rest.clear();
                Ok(())
            }
        }
    }

    /// Bytes for a unidirectional stream whose state is known.
    fn continue_uni(
        &mut self,
        stream: u64,
        slot: Slot,
        data: &mut Bytes,
        fin: bool,
        now: u64,
    ) -> Result<(), ConnError> {
        match slot {
            Slot::Control(control) => self.recv_control(stream, control, data, fin, now),
            Slot::Encoder => {
                if fin {
                    return Err(self.fail(ErrorCode::H3_CLOSED_CRITICAL_STREAM, "QPACK encoder stream ended"));
                }
                if !encoder_stream_bytes_ok(data) {
                    return Err(self.fail(
                        ErrorCode::QPACK_ENCODER_STREAM_ERROR,
                        "encoder instruction other than capacity 0",
                    ));
                }
                for _ in 0..data.len() {
                    if !self.within(Counter::Control, now) {
                        return Err(self.fail(
                            ErrorCode::H3_EXCESSIVE_LOAD,
                            "too many QPACK encoder instructions",
                        ));
                    }
                }
                self.streams.insert(stream, Slot::Encoder);
                data.clear();
                Ok(())
            }
            Slot::Decoder(mut decoder) => {
                if fin {
                    return Err(self.fail(ErrorCode::H3_CLOSED_CRITICAL_STREAM, "QPACK decoder stream ended"));
                }
                let Ok(instructions) = decoder.accept(data) else {
                    return Err(self.fail(
                        ErrorCode::QPACK_DECODER_STREAM_ERROR,
                        "decoder instruction that refers to no dynamic entry",
                    ));
                };
                let limit = self.cfg.abuse.peer_resets_per_window.saturating_mul(2).max(200);
                for _ in 0..instructions {
                    if self.qpack_decoder_instructions.hit(now, self.cfg.abuse.window_ms) > limit {
                        return Err(self.fail(
                            ErrorCode::H3_EXCESSIVE_LOAD,
                            "too many QPACK decoder instructions",
                        ));
                    }
                }
                self.streams.insert(stream, Slot::Decoder(decoder));
                data.clear();
                Ok(())
            }
            Slot::Pending(_) | Slot::Request(_) => {
                Err(self.fail(ErrorCode::H3_INTERNAL_ERROR, "stream state does not match its type"))
            }
        }
    }

    /// RESET_STREAM from the peer: the peer's sending side is cancelled.
    pub fn on_reset(&mut self, stream: u64, code: ErrorCode, now_ms: u64) -> Result<(), ConnError> {
        if let Some(e) = self.closed {
            return Err(e);
        }
        if is_uni(stream) {
            if self.is_ours(stream) {
                return Ok(());
            }
            return match self.streams.remove(&stream) {
                None if self.tombstones.contains(&stream) => Ok(()),
                None | Some(Slot::Pending(_)) => self.ended_without_type(stream, now_ms),
                Some(_) => Err(self.fail(
                    ErrorCode::H3_CLOSED_CRITICAL_STREAM,
                    "a critical stream was reset by the peer",
                )),
            };
        }
        match self.streams.remove(&stream) {
            // (All of the message has come: nothing was cancelled.)
            Some(Slot::Request(mut req)) if req.recv_open => {
                self.count_given_up(now_ms)?;
                req.recv_open = false;
                self.given_up(stream, &req, code);
                // Half a message is no use to anybody, so our half ends too.
                self.cancel(stream, &req, ErrorCode::H3_REQUEST_CANCELLED);
                Ok(())
            }
            Some(other) => {
                self.streams.insert(stream, other);
                Ok(())
            }
            None => Ok(()),
        }
    }

    /// Tells the application, if it knows the stream.
    fn given_up(&mut self, stream: u64, req: &Request, code: ErrorCode) {
        if self.role == super::Role::Client || req.phase != Phase::Head {
            self.events.push_back(Event::Reset {
                stream,
                code,
                by_peer: true,
            });
        }
    }

    /// STOP_SENDING from the peer: it does not want what we send on the stream. The transport
    /// must not answer it: what there is to answer is queued.
    pub fn on_stop_sending(&mut self, stream: u64, code: ErrorCode, now_ms: u64) -> Result<(), ConnError> {
        if let Some(e) = self.closed {
            return Err(e);
        }
        if is_uni(stream) {
            // Our own control and QPACK streams are critical: the peer may not ask for them to
            // stop (RFC 9114 section 6.2.1).
            let control = self.control_id();
            let critical = self.is_ours(stream) && stream >= control && stream <= control + 8 && (stream - control).is_multiple_of(4);
            if critical {
                return Err(self.fail(
                    ErrorCode::H3_CLOSED_CRITICAL_STREAM,
                    "the peer asked to stop a critical stream",
                ));
            }
            return Ok(());
        }
        match self.streams.remove(&stream) {
            Some(Slot::Request(mut req)) if req.send_open => {
                self.count_given_up(now_ms)?;
                // It is answered with a reset that has the same code (RFC 9000 section 3.5).
                self.out.push_back(Output::Reset { stream, code });
                req.send_open = false;
                if self.role == super::Role::Server {
                    // A client that does not want the response has cancelled the request.
                    self.given_up(stream, &req, code);
                    self.cancel(stream, &req, ErrorCode::H3_REQUEST_CANCELLED);
                    return Ok(());
                }
                self.events.push_back(Event::Stopped { stream, code });
                if req.is_done() {
                    self.forget(stream, &req);
                } else {
                    self.streams.insert(stream, Slot::Request(req));
                }
                Ok(())
            }
            Some(other) => {
                self.streams.insert(stream, other);
                Ok(())
            }
            None => Ok(()),
        }
    }
}
