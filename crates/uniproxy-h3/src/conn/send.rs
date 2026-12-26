//! What this side sends: request streams (open, head, content, trailers), responses, resets,
//! and GOAWAY frames.
//!
//! A head is encoded straight into the output buffer of its stream. Only the frame length is
//! not known before the encoding, so the length is put in front of the encoded block after it,
//! which moves the block once. Content is copied once, from the caller's slice into the output.

use bytes::Bytes;
use uniproxy_h2::headers::{MessageKind, validate_fields};

use super::head::{request_kind, status};
use super::request::{Phase, Request};
use super::streams::Slot;
use super::{Connection, Role};
use crate::error::{ErrorCode, SendError};
use crate::frame;
use crate::qpack::encode_section;
use crate::varint;

/// Bytes an entry costs in a field section's size (RFC 9114 section 4.2.2).
const FIELD_OVERHEAD: usize = 32;

impl Connection {
    /// Opens a request stream (client side) and sends its head. With `end_stream` the request
    /// has no content. Content follows with [`Connection::send_data`]. Returns the stream id.
    pub fn open(&mut self, fields: &[(&[u8], &[u8])], end_stream: bool) -> Result<u64, SendError> {
        self.check_open()?;
        if self.role != Role::Client {
            return Err(SendError::NotClient);
        }
        if self.shutdown_blocks_open() || self.open_requests >= self.cfg.max_request_streams {
            return Err(SendError::NoCapacity);
        }
        let kind = request_kind(fields.iter().copied());
        validate_fields(0, kind, fields.iter().copied()).map_err(|_| SendError::InvalidFields)?;
        if kind == MessageKind::ExtendedConnect && self.takes_connect_protocol() != Some(true) {
            return Err(SendError::ProtocolNotEnabled);
        }
        self.check_field_size(fields)?;
        self.check_room()?;
        let stream = self.next_request;
        if stream > varint::MAX - 4 {
            return Err(SendError::NoCapacity);
        }
        self.next_request += 4;
        let head_request = fields.iter().any(|&(n, v)| n == b":method" && v == b"HEAD");
        self.open_requests += 1;
        self.streams.insert(
            stream,
            Slot::Request(Box::new(Request::new(
                Phase::Head,
                true,
                !end_stream,
                true,
                head_request,
                0,
            ))),
        );
        self.out.push_back(crate::event::Output::Open { stream });
        self.write_head(stream, fields, end_stream);
        Ok(stream)
    }

    /// Sends a head on a request stream the peer opened, or trailers on any stream whose head
    /// was sent. A response may be interim (1xx): it does not end the head phase and cannot end
    /// the stream.
    pub fn send_headers(
        &mut self,
        stream: u64,
        fields: &[(&[u8], &[u8])],
        end_stream: bool,
    ) -> Result<(), SendError> {
        self.check_open()?;
        self.check_room()?;
        let (head_sent, send_open) = match self.streams.get(&stream) {
            Some(Slot::Request(r)) => (r.head_sent, r.send_open),
            _ => return Err(SendError::StreamNotOpen),
        };
        if !send_open {
            return Err(SendError::StreamNotOpen);
        }
        if head_sent {
            // Trailers.
            if !end_stream {
                return Err(SendError::TrailersMustEndStream);
            }
            validate_fields(0, MessageKind::Trailers, fields.iter().copied())
                .map_err(|_| SendError::InvalidFields)?;
            self.check_field_size(fields)?;
            self.write_head(stream, fields, true);
            self.close_send(stream);
            return Ok(());
        }
        // The response head of a server.
        if self.role != Role::Server {
            return Err(SendError::InvalidFields);
        }
        let code = status(fields.iter().copied()).filter(|&s| s != 101).ok_or(SendError::InvalidFields)?;
        validate_fields(0, MessageKind::Response, fields.iter().copied())
            .map_err(|_| SendError::InvalidFields)?;
        self.check_field_size(fields)?;
        if (100..200).contains(&code) {
            if end_stream {
                return Err(SendError::InvalidFields);
            }
            self.write_head(stream, fields, false);
            return Ok(());
        }
        self.write_head(stream, fields, end_stream);
        if let Some(Slot::Request(r)) = self.streams.get_mut(&stream) {
            r.head_sent = true;
            if matches!(code, 204 | 304) {
                r.no_content = true;
            }
        }
        if end_stream {
            self.close_send(stream);
        }
        Ok(())
    }

    /// Sends content on a stream whose head was sent. Returns how many bytes were taken: fewer
    /// than `data.len()` when the output is full. `end_stream` ends the stream with the last of
    /// them, so it is only applied when all were taken.
    pub fn send_data(&mut self, stream: u64, data: &[u8], end_stream: bool) -> Result<usize, SendError> {
        self.check_open()?;
        let (head_sent, send_open, no_content) = match self.streams.get(&stream) {
            Some(Slot::Request(r)) => (r.head_sent, r.send_open, r.no_content),
            _ => return Err(SendError::StreamNotOpen),
        };
        if !send_open {
            return Err(SendError::StreamNotOpen);
        }
        if !head_sent {
            return Err(SendError::HeadersNotSent);
        }
        // A response with no content takes none (RFC 9110 section 6.4.1).
        if no_content && self.role == Role::Server && !data.is_empty() {
            return Err(SendError::BodyNotAllowed);
        }
        let room = self.cfg.max_pending_output.saturating_sub(self.out_bytes);
        let n = data.len().min(room);
        let fin = end_stream && n == data.len();
        if n == 0 && !fin {
            return Ok(0);
        }
        let mut buf = Vec::with_capacity(n + 16);
        if n > 0 {
            frame::write_header(&mut buf, frame::DATA, n as u64);
            buf.extend_from_slice(&data[..n]);
        }
        self.push_data(stream, buf, fin);
        if fin {
            self.close_send(stream);
        }
        Ok(n)
    }

    /// Announces content of `len` bytes, for a transport that takes it from its owner without a
    /// copy here: gives what comes before them on the stream, after all that
    /// [`Connection::poll_output`] had for it. The machine counts on it that exactly `len` bytes
    /// follow. [`Connection::send_data`] without data ends the stream.
    pub fn announce_data(&mut self, stream: u64, len: usize) -> Result<Bytes, SendError> {
        self.check_open()?;
        let Some(Slot::Request(r)) = self.streams.get(&stream) else { return Err(SendError::StreamNotOpen) };
        if !r.send_open {
            return Err(SendError::StreamNotOpen);
        }
        if !r.head_sent {
            return Err(SendError::HeadersNotSent);
        }
        if r.no_content && self.role == Role::Server {
            return Err(SendError::BodyNotAllowed);
        }
        let mut header = Vec::with_capacity(9);
        frame::write_header(&mut header, frame::DATA, len as u64);
        Ok(header.into())
    }

    /// Cancels a request stream in those directions that are still open: with RESET_STREAM what
    /// we send, with STOP_SENDING what the peer sends. The application is not told: it asked.
    pub fn send_reset(&mut self, stream: u64, code: ErrorCode) -> Result<(), SendError> {
        match self.streams.remove(&stream) {
            Some(Slot::Request(r)) => {
                self.cancel(stream, &r, code);
                Ok(())
            }
            other => {
                if let Some(slot) = other {
                    self.streams.insert(stream, slot);
                }
                Err(SendError::StreamNotOpen)
            }
        }
    }

    /// Cancels a request stream that was rejected as malformed, counting toward own-reset and
    /// glitch limits so repeated bad requests close the connection.
    pub fn reject_stream(&mut self, stream: u64, code: ErrorCode, now: u64) {
        if self.closed.is_some() {
            return;
        }
        if let Some(Slot::Request(r)) = self.streams.remove(&stream) {
            let _ = self.stream_error(stream, &r, code, false, now);
        }
    }

    /// Ends our sending side of a request stream. The stream is forgotten when the peer's side
    /// has ended too.
    fn close_send(&mut self, stream: u64) {
        if let Some(Slot::Request(mut r)) = self.streams.remove(&stream) {
            r.send_open = false;
            if r.is_done() {
                self.forget(stream, &r);
            } else {
                self.streams.insert(stream, Slot::Request(r));
            }
        }
    }

    /// Writes a HEADERS frame for `fields` as one output chunk.
    pub(super) fn write_head(&mut self, stream: u64, fields: &[(&[u8], &[u8])], fin: bool) {
        let mut buf = Vec::with_capacity(64);
        buf.push(frame::HEADERS as u8);
        let start = buf.len();
        encode_section(fields.iter().copied(), &mut buf);
        let len = buf.len() - start;
        let mut length = Vec::with_capacity(8);
        varint::encode(&mut length, len as u64);
        buf.splice(start..start, length);
        self.push_data(stream, buf, fin);
    }

    /// Writes a GOAWAY on our control stream (RFC 9114 section 7.2.6).
    pub(super) fn write_goaway(&mut self, id: u64) {
        let mut payload = Vec::with_capacity(8);
        varint::encode(&mut payload, id);
        let mut buf = Vec::with_capacity(payload.len() + 2);
        frame::write_header(&mut buf, frame::GOAWAY, payload.len() as u64);
        buf.extend_from_slice(&payload);
        let control = self.control_id();
        self.push_data(control, buf, false);
    }

    /// No new request streams once a shutdown began, or once the peer said it will not take
    /// them.
    fn shutdown_blocks_open(&self) -> bool {
        self.our_goaway.is_some() || self.peer_goaway.is_some()
    }

    /// Output must have room for a head, which cannot be cut short.
    fn check_room(&self) -> Result<(), SendError> {
        if self.out_bytes >= self.cfg.max_pending_output {
            Err(SendError::Full)
        } else {
            Ok(())
        }
    }

    /// The fields must fit the peer's SETTINGS_MAX_FIELD_SECTION_SIZE (RFC 9114 section 4.2.2).
    fn check_field_size(&self, fields: &[(&[u8], &[u8])]) -> Result<(), SendError> {
        let Some(limit) = self.peer.and_then(|p| p.max_field_section_size) else {
            return Ok(());
        };
        let size: u64 = fields
            .iter()
            .map(|(n, v)| (n.len() + v.len() + FIELD_OVERHEAD) as u64)
            .sum();
        if size > limit {
            Err(SendError::FieldSectionTooLarge)
        } else {
            Ok(())
        }
    }
}
