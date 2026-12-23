//! Heads and trailers: decoding with QPACK, the field rules of RFC 9114 section 4.2 and 4.3
//! (checked by `uniproxy_h2::headers::validate_fields`), and the events they make.
//!
//! The field rules are the ones of RFC 9113 sections 8.2 and 8.3, which RFC 9114 repeats in
//! sections 4.2 and 4.3: field names in lowercase, no connection-specific fields, TE only with
//! `trailers`, pseudo-headers first, once each, and the ones of the message kind. The
//! differences that RFC 9114 adds are: `:protocol` is validated like RFC 9220 section 3
//! (`ExtendedConnect`), and an HTTP/3 request with `:authority` and `host` must agree, as
//! before. Nothing else differs that this crate checks.

use uniproxy_h2::headers::{MessageKind, validate_fields};

use super::Connection;
use super::fail::Fail;
use super::request::{Phase, Request};
use crate::error::ErrorCode;
use crate::event::{Event, HeaderField};
use crate::qpack::{DecodeError, Limits, decode_section};

/// The fields as borrowed pairs, for validation and encoding.
pub(super) fn pairs(fields: &[HeaderField]) -> Vec<(&[u8], &[u8])> {
    fields.iter().map(|(n, v)| (n.as_slice(), v.as_slice())).collect()
}

/// The kind of request a field list makes (RFC 9114 section 4.4 and RFC 9220 section 3).
pub(super) fn request_kind(fields: &[(&[u8], &[u8])]) -> MessageKind {
    let mut connect = false;
    let mut protocol = false;
    for &(name, value) in fields {
        if name == b":method" {
            connect = value == b"CONNECT";
        } else if name == b":protocol" {
            protocol = true;
        }
    }
    match (connect, protocol) {
        (true, true) => MessageKind::ExtendedConnect,
        (true, false) => MessageKind::ConnectRequest,
        (false, _) => MessageKind::Request,
    }
}

/// The value of `:status`, if the field list has one that is a number.
pub(super) fn status(fields: &[(&[u8], &[u8])]) -> Option<u16> {
    let (_, value) = fields.iter().find(|(name, _)| *name == b":status")?;
    std::str::from_utf8(value).ok()?.parse::<u16>().ok()
}

/// `content-length` (RFC 9110 section 8.6): digits only, and all copies equal.
pub(super) fn content_length(fields: &[(&[u8], &[u8])]) -> Result<Option<u64>, ()> {
    let mut found = None;
    for &(name, value) in fields {
        if name != b"content-length" {
            continue;
        }
        if value.is_empty() || value.len() > 19 || !value.iter().all(u8::is_ascii_digit) {
            return Err(());
        }
        let n = value
            .iter()
            .fold(0u64, |acc, &d| acc * 10 + u64::from(d - b'0'));
        match found {
            Some(prev) if prev != n => return Err(()),
            _ => found = Some(n),
        }
    }
    Ok(found)
}

impl Connection {
    /// A complete HEADERS payload: decode it, then take it as the head or the trailers the
    /// phase expects.
    pub(super) fn request_head(&mut self, stream: u64, req: &mut Request, last: bool) -> Result<(), Fail> {
        let limits = Limits {
            max_size: self.cfg.max_field_section_size,
            max_fields: self.cfg.max_field_count,
        };
        let mut fields = Vec::new();
        let decoded = decode_section(&req.collect, limits, &mut fields);
        req.collect.clear();
        decoded.map_err(|e| match e {
            // An error of the connection (RFC 9204 section 2.2.3).
            DecodeError::Decompression => {
                Fail::Conn(ErrorCode::QPACK_DECOMPRESSION_FAILED, "a field section that cannot be decoded")
            }
            DecodeError::TooLarge => self.too_large(req),
        })?;
        match req.phase {
            Phase::Head if self.is_server_side() => self.accept_request(stream, req, fields, last),
            Phase::Head => self.response_head(stream, req, fields, last),
            Phase::Body => self.trailers(stream, req, fields),
            Phase::Trailers => Err(Fail::Conn(
                ErrorCode::H3_FRAME_UNEXPECTED,
                "HEADERS after the trailers",
            )),
        }
    }

    /// The request head of a client, on a server.
    fn accept_request(
        &mut self,
        stream: u64,
        req: &mut Request,
        fields: Vec<HeaderField>,
        last: bool,
    ) -> Result<(), Fail> {
        let p = pairs(&fields);
        let kind = request_kind(&p);
        validate_fields(0, kind, p.iter().copied())
            .map_err(|_| Fail::Stream(ErrorCode::H3_MESSAGE_ERROR))?;
        // Extended CONNECT is malformed unless we enabled it (RFC 9220 section 3).
        if kind == MessageKind::ExtendedConnect && !self.cfg.connect_protocol {
            return Err(Fail::Stream(ErrorCode::H3_MESSAGE_ERROR));
        }
        let length = content_length(&p).map_err(|()| Fail::Stream(ErrorCode::H3_MESSAGE_ERROR))?;
        // What follows an extended CONNECT is no content, so it has no length.
        if length.is_some_and(|n| kind == MessageKind::ExtendedConnect || (last && n != 0)) {
            return Err(Fail::Stream(ErrorCode::H3_MESSAGE_ERROR));
        }
        // A response to HEAD has no content whatever the length says (RFC 9110 section 9.3.2).
        let is_head = p.iter().any(|&(n, v)| n == b":method" && v == b"HEAD");
        req.phase = Phase::Body;
        req.no_content = is_head;
        req.content_length = length;
        req.end_emitted = last;
        self.events.push_back(Event::Request {
            stream,
            headers: fields,
            end_stream: last,
        });
        Ok(())
    }

    /// A response head on a client: an interim one keeps the phase, the final one starts the
    /// content.
    fn response_head(
        &mut self,
        stream: u64,
        req: &mut Request,
        fields: Vec<HeaderField>,
        last: bool,
    ) -> Result<(), Fail> {
        let p = pairs(&fields);
        validate_fields(0, MessageKind::Response, p.iter().copied())
            .map_err(|_| Fail::Stream(ErrorCode::H3_MESSAGE_ERROR))?;
        // HTTP/3 has no 101 (RFC 9114 section 4.5).
        let code = status(&p).filter(|&s| s != 101).ok_or(Fail::Stream(ErrorCode::H3_MESSAGE_ERROR))?;
        if (100..200).contains(&code) {
            req.interim_seen = true;
            self.events.push_back(Event::Response {
                stream,
                headers: fields,
                end_stream: false,
            });
            return Ok(());
        }
        if matches!(code, 204 | 304) {
            req.no_content = true;
        }
        let length = if req.no_content {
            Some(0)
        } else {
            content_length(&p).map_err(|()| Fail::Stream(ErrorCode::H3_MESSAGE_ERROR))?
        };
        if last && length.is_some_and(|n| n != 0) {
            return Err(Fail::Stream(ErrorCode::H3_MESSAGE_ERROR));
        }
        req.phase = Phase::Body;
        req.content_length = length;
        req.end_emitted = last;
        self.events.push_back(Event::Response {
            stream,
            headers: fields,
            end_stream: last,
        });
        Ok(())
    }

    /// The trailing HEADERS: no pseudo-headers, and nothing but the end of the stream after.
    fn trailers(&mut self, stream: u64, req: &mut Request, fields: Vec<HeaderField>) -> Result<(), Fail> {
        let p = pairs(&fields);
        validate_fields(0, MessageKind::Trailers, p.iter().copied())
            .map_err(|_| Fail::Stream(ErrorCode::H3_MESSAGE_ERROR))?;
        // No content comes after them, so it must be complete.
        if req.content_length.is_some_and(|n| n != req.received) {
            return Err(Fail::Stream(ErrorCode::H3_MESSAGE_ERROR));
        }
        req.phase = Phase::Trailers;
        // Trailers end the message: no empty end event follows them.
        req.end_emitted = true;
        self.events.push_back(Event::Trailers {
            stream,
            headers: fields,
        });
        Ok(())
    }

    fn is_server_side(&self) -> bool {
        self.role == super::Role::Server
    }
}
