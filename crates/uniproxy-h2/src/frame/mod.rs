//! HTTP/2 frame codec (RFC 9113 sections 4 and 6). Sans-IO: parsing borrows
//! from the caller's buffer, encoding appends to a caller-provided `Vec`.

use crate::error::{ErrorCode, H2Error, StreamId};

mod encode;
#[cfg(test)]
mod tests;

pub use encode::*;

pub const FRAME_HEADER_LEN: usize = 9;
pub const DEFAULT_MAX_FRAME_SIZE: u32 = 16_384;
/// 2^24 - 1, the largest value the 24-bit length field can carry.
pub const MAX_FRAME_SIZE_LIMIT: u32 = (1 << 24) - 1;
/// 2^31 - 1, the largest flow-control window and window increment.
pub const MAX_WINDOW_SIZE: u32 = (1 << 31) - 1;

/// Largest valid stream identifier (31 bits).
const MAX_STREAM_ID: u32 = (1 << 31) - 1;
const RESERVED_BIT: u32 = 1 << 31;

pub mod frame_type {
    pub const DATA: u8 = 0x0;
    pub const HEADERS: u8 = 0x1;
    pub const PRIORITY: u8 = 0x2;
    pub const RST_STREAM: u8 = 0x3;
    pub const SETTINGS: u8 = 0x4;
    pub const PUSH_PROMISE: u8 = 0x5;
    pub const PING: u8 = 0x6;
    pub const GOAWAY: u8 = 0x7;
    pub const WINDOW_UPDATE: u8 = 0x8;
    pub const CONTINUATION: u8 = 0x9;
}

pub mod flags {
    pub const ACK: u8 = 0x1; // SETTINGS, PING
    pub const END_STREAM: u8 = 0x1; // DATA, HEADERS
    pub const END_HEADERS: u8 = 0x4; // HEADERS, PUSH_PROMISE, CONTINUATION
    pub const PADDED: u8 = 0x8; // DATA, HEADERS, PUSH_PROMISE
    pub const PRIORITY: u8 = 0x20; // HEADERS
}

pub mod setting_id {
    pub const HEADER_TABLE_SIZE: u16 = 0x1;
    pub const ENABLE_PUSH: u16 = 0x2;
    pub const MAX_CONCURRENT_STREAMS: u16 = 0x3;
    pub const INITIAL_WINDOW_SIZE: u16 = 0x4;
    pub const MAX_FRAME_SIZE: u16 = 0x5;
    pub const MAX_HEADER_LIST_SIZE: u16 = 0x6;
    pub const ENABLE_CONNECT_PROTOCOL: u16 = 0x8;
}

/// The fixed 9-octet frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    /// Payload length in octets (24 bits on the wire).
    pub length: u32,
    pub frame_type: u8,
    pub flags: u8,
    pub stream_id: StreamId,
}

impl FrameHeader {
    /// Infallible: every 9-byte array is a header. Validation happens per frame type.
    /// The reserved bit of the stream identifier is ignored (RFC 9113 section 4.1).
    pub fn parse(buf: &[u8; FRAME_HEADER_LEN]) -> Self {
        Self {
            length: u32::from_be_bytes([0, buf[0], buf[1], buf[2]]),
            frame_type: buf[3],
            flags: buf[4],
            stream_id: u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) & !RESERVED_BIT,
        }
    }

    /// Appends the 9-byte header. Fails if `length` or `stream_id` do not fit.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        write_header(
            out,
            self.length as usize,
            self.frame_type,
            self.flags,
            self.stream_id,
        )
    }
}

/// PRIORITY information (RFC 9113 section 6.3). Deprecated by RFC 9113 but still
/// framed and bounded here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Priority {
    pub exclusive: bool,
    pub dependency: StreamId,
    /// Wire value; the effective weight is `weight + 1`.
    pub weight: u8,
}

/// Parsed SETTINGS payload. Built only by `parse_frame`, which validates every
/// known setting, so iterating never yields an invalid known value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings<'a> {
    payload: &'a [u8],
}

impl<'a> Settings<'a> {
    /// Yields `(identifier, value)` for every entry, including unknown identifiers,
    /// which the receiver must ignore.
    pub fn iter(&self) -> impl Iterator<Item = (u16, u32)> + 'a {
        self.payload.as_chunks::<6>().0.iter().map(|c| {
            (
                u16::from_be_bytes([c[0], c[1]]),
                u32::from_be_bytes([c[2], c[3], c[4], c[5]]),
            )
        })
    }
}

/// One parsed frame. Every slice borrows from the input buffer. Padding is removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Frame<'a> {
    Data {
        stream_id: StreamId,
        end_stream: bool,
        data: &'a [u8],
        /// The whole payload length including padding. Flow control counts this, not
        /// `data.len()` (RFC 9113 6.1), or a peer could overrun windows with padding.
        flow_len: u32,
    },
    Headers {
        stream_id: StreamId,
        end_stream: bool,
        end_headers: bool,
        priority: Option<Priority>,
        block: &'a [u8],
    },
    Priority {
        stream_id: StreamId,
        priority: Priority,
    },
    RstStream {
        stream_id: StreamId,
        code: ErrorCode,
    },
    Settings {
        ack: bool,
        settings: Settings<'a>,
    },
    /// Parsed so that a server can reject it. The promised id is validated to be non-zero.
    PushPromise {
        stream_id: StreamId,
        end_headers: bool,
        promised_id: StreamId,
        block: &'a [u8],
    },
    Ping {
        ack: bool,
        opaque: [u8; 8],
    },
    GoAway {
        last_stream_id: StreamId,
        code: ErrorCode,
        debug_data: &'a [u8],
    },
    WindowUpdate {
        stream_id: StreamId,
        increment: u32,
    },
    Continuation {
        stream_id: StreamId,
        end_headers: bool,
        block: &'a [u8],
    },
    /// Unknown frame types must be discarded (RFC 9113 section 4.1). The header is
    /// returned so the connection layer can still apply the mid-field-block rule.
    Unknown {
        frame_type: u8,
        flags: u8,
        stream_id: StreamId,
    },
}

/// Encoder-side failure (values that cannot be represented on the wire).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncodeError {
    PayloadTooLarge,
    InvalidStreamId,
    InvalidWindowIncrement,
}

impl std::fmt::Display for EncodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::PayloadTooLarge => "frame payload exceeds 2^24-1 octets",
            Self::InvalidStreamId => "stream identifier exceeds 2^31-1",
            Self::InvalidWindowIncrement => "window increment must be in 1..=2^31-1",
        };
        f.write_str(s)
    }
}

impl std::error::Error for EncodeError {}

/// Decodes one frame from the front of `buf`.
///
/// Returns `Ok(None)` when more bytes are needed. The frame length is checked
/// against `max_frame_size` as soon as the 9-byte header is available, so an
/// oversized frame is rejected without buffering its payload.
/// On success returns the frame and the number of bytes it occupied.
pub fn decode_frame(
    buf: &[u8],
    max_frame_size: u32,
) -> Result<Option<(Frame<'_>, usize)>, H2Error> {
    let Some(head) = buf.first_chunk::<FRAME_HEADER_LEN>() else {
        return Ok(None);
    };
    let header = FrameHeader::parse(head);
    if header.length > max_frame_size {
        return Err(frame_size_error(&header));
    }
    let total = FRAME_HEADER_LEN + header.length as usize;
    let Some(payload) = buf.get(FRAME_HEADER_LEN..total) else {
        return Ok(None);
    };
    Ok(Some((parse_frame(header, payload)?, total)))
}

/// Parses a complete frame. `payload.len()` must equal `header.length`.
pub fn parse_frame(header: FrameHeader, payload: &[u8]) -> Result<Frame<'_>, H2Error> {
    debug_assert_eq!(payload.len(), header.length as usize);
    let sid = header.stream_id;
    let fl = header.flags;
    let end_stream = fl & flags::END_STREAM != 0;
    let end_headers = fl & flags::END_HEADERS != 0;
    let padded = fl & flags::PADDED != 0;

    // Frames other than DATA, HEADERS, PUSH_PROMISE, PRIORITY, and the
    // unknown ones must be on the right stream; check that first.
    match header.frame_type {
        frame_type::DATA => {
            if sid == 0 {
                return Err(conn(ErrorCode::PROTOCOL_ERROR));
            }
            let data = strip_padding(
                payload,
                padded,
                H2Error::stream(sid, ErrorCode::FRAME_SIZE_ERROR),
                conn(ErrorCode::PROTOCOL_ERROR),
            )?;
            Ok(Frame::Data {
                stream_id: sid,
                end_stream,
                data,
                flow_len: header.length,
            })
        }
        frame_type::HEADERS => {
            if sid == 0 {
                return Err(conn(ErrorCode::PROTOCOL_ERROR));
            }
            let body = strip_padding(
                payload,
                padded,
                conn(ErrorCode::FRAME_SIZE_ERROR),
                conn(ErrorCode::PROTOCOL_ERROR),
            )?;
            let (priority, block) = if fl & flags::PRIORITY != 0 {
                let (pbytes, rest) =
                    split_at_checked(body, 5).ok_or(conn(ErrorCode::FRAME_SIZE_ERROR))?;
                let priority = parse_priority(pbytes);
                // For the connection, not for the stream alone: nobody would read the block, and the
                // next one would be read with another table than it was written with.
                if priority.dependency == sid {
                    return Err(conn(ErrorCode::PROTOCOL_ERROR));
                }
                (Some(priority), rest)
            } else {
                (None, body)
            };
            Ok(Frame::Headers {
                stream_id: sid,
                end_stream,
                end_headers,
                priority,
                block,
            })
        }
        frame_type::PRIORITY => {
            if sid == 0 {
                return Err(conn(ErrorCode::PROTOCOL_ERROR));
            }
            if payload.len() != 5 {
                return Err(H2Error::stream(sid, ErrorCode::FRAME_SIZE_ERROR));
            }
            let priority = parse_priority(payload);
            if priority.dependency == sid {
                return Err(H2Error::stream(sid, ErrorCode::PROTOCOL_ERROR));
            }
            Ok(Frame::Priority {
                stream_id: sid,
                priority,
            })
        }
        frame_type::RST_STREAM => {
            if sid == 0 {
                return Err(conn(ErrorCode::PROTOCOL_ERROR));
            }
            let bytes: [u8; 4] = payload
                .try_into()
                .map_err(|_| conn(ErrorCode::FRAME_SIZE_ERROR))?;
            Ok(Frame::RstStream {
                stream_id: sid,
                code: ErrorCode(u32::from_be_bytes(bytes)),
            })
        }
        frame_type::SETTINGS => {
            if sid != 0 {
                return Err(conn(ErrorCode::PROTOCOL_ERROR));
            }
            if fl & flags::ACK != 0 {
                if !payload.is_empty() {
                    return Err(conn(ErrorCode::FRAME_SIZE_ERROR));
                }
                return Ok(Frame::Settings {
                    ack: true,
                    settings: Settings { payload: &[] },
                });
            }
            if !payload.len().is_multiple_of(6) {
                return Err(conn(ErrorCode::FRAME_SIZE_ERROR));
            }
            let settings = Settings { payload };
            for (id, value) in settings.iter() {
                validate_setting(id, value)?;
            }
            Ok(Frame::Settings {
                ack: false,
                settings,
            })
        }
        frame_type::PUSH_PROMISE => {
            if sid == 0 {
                return Err(conn(ErrorCode::PROTOCOL_ERROR));
            }
            let body = strip_padding(
                payload,
                padded,
                conn(ErrorCode::FRAME_SIZE_ERROR),
                conn(ErrorCode::PROTOCOL_ERROR),
            )?;
            let (pbytes, block) =
                split_at_checked(body, 4).ok_or(conn(ErrorCode::FRAME_SIZE_ERROR))?;
            let promised_id =
                u32::from_be_bytes([pbytes[0], pbytes[1], pbytes[2], pbytes[3]]) & !RESERVED_BIT;
            if promised_id == 0 {
                return Err(conn(ErrorCode::PROTOCOL_ERROR));
            }
            Ok(Frame::PushPromise {
                stream_id: sid,
                end_headers,
                promised_id,
                block,
            })
        }
        frame_type::PING => {
            if sid != 0 {
                return Err(conn(ErrorCode::PROTOCOL_ERROR));
            }
            let opaque: [u8; 8] = payload
                .try_into()
                .map_err(|_| conn(ErrorCode::FRAME_SIZE_ERROR))?;
            Ok(Frame::Ping {
                ack: fl & flags::ACK != 0,
                opaque,
            })
        }
        frame_type::GOAWAY => {
            if sid != 0 {
                return Err(conn(ErrorCode::PROTOCOL_ERROR));
            }
            let (head, debug_data) =
                split_at_checked(payload, 8).ok_or(conn(ErrorCode::FRAME_SIZE_ERROR))?;
            let last_stream_id =
                u32::from_be_bytes([head[0], head[1], head[2], head[3]]) & !RESERVED_BIT;
            let code = ErrorCode(u32::from_be_bytes([head[4], head[5], head[6], head[7]]));
            Ok(Frame::GoAway {
                last_stream_id,
                code,
                debug_data,
            })
        }
        frame_type::WINDOW_UPDATE => {
            let bytes: [u8; 4] = payload
                .try_into()
                .map_err(|_| conn(ErrorCode::FRAME_SIZE_ERROR))?;
            let increment = u32::from_be_bytes(bytes) & !RESERVED_BIT;
            if increment == 0 {
                return Err(if sid == 0 {
                    conn(ErrorCode::PROTOCOL_ERROR)
                } else {
                    H2Error::stream(sid, ErrorCode::PROTOCOL_ERROR)
                });
            }
            Ok(Frame::WindowUpdate {
                stream_id: sid,
                increment,
            })
        }
        frame_type::CONTINUATION => {
            if sid == 0 {
                return Err(conn(ErrorCode::PROTOCOL_ERROR));
            }
            Ok(Frame::Continuation {
                stream_id: sid,
                end_headers,
                block: payload,
            })
        }
        other => Ok(Frame::Unknown {
            frame_type: other,
            flags: fl,
            stream_id: sid,
        }),
    }
}

fn conn(code: ErrorCode) -> H2Error {
    H2Error::connection(code)
}

/// Frame size errors: connection-scoped for header blocks, SETTINGS, stream 0,
/// and fixed-length RST_STREAM, WINDOW_UPDATE and PING (RFC 9113 sections 4.2, 6.4, 6.7, 6.9).
fn frame_size_error(h: &FrameHeader) -> H2Error {
    let connection_scoped = h.stream_id == 0
        || matches!(
            h.frame_type,
            frame_type::HEADERS
                | frame_type::PUSH_PROMISE
                | frame_type::CONTINUATION
                | frame_type::SETTINGS
                | frame_type::RST_STREAM
                | frame_type::PING
                | frame_type::GOAWAY
                | frame_type::WINDOW_UPDATE
        );
    if connection_scoped {
        conn(ErrorCode::FRAME_SIZE_ERROR)
    } else {
        H2Error::stream(h.stream_id, ErrorCode::FRAME_SIZE_ERROR)
    }
}

/// Removes the Pad Length octet and the trailing padding (RFC 9113 section 6.1).
fn strip_padding(
    payload: &[u8],
    padded: bool,
    missing: H2Error,
    too_long: H2Error,
) -> Result<&[u8], H2Error> {
    if !padded {
        return Ok(payload);
    }
    let (&pad_len, rest) = payload.split_first().ok_or(missing)?;
    let pad_len = usize::from(pad_len);
    if pad_len > rest.len() {
        return Err(too_long);
    }
    Ok(&rest[..rest.len() - pad_len])
}

fn parse_priority(b: &[u8]) -> Priority {
    let dep = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
    Priority {
        exclusive: dep & RESERVED_BIT != 0,
        dependency: dep & !RESERVED_BIT,
        weight: b[4],
    }
}

fn validate_setting(id: u16, value: u32) -> Result<(), H2Error> {
    match id {
        setting_id::ENABLE_PUSH if value > 1 => Err(conn(ErrorCode::PROTOCOL_ERROR)),
        setting_id::ENABLE_CONNECT_PROTOCOL if value > 1 => Err(conn(ErrorCode::PROTOCOL_ERROR)),
        setting_id::INITIAL_WINDOW_SIZE if value > MAX_WINDOW_SIZE => {
            Err(conn(ErrorCode::FLOW_CONTROL_ERROR))
        }
        setting_id::MAX_FRAME_SIZE
            if !(DEFAULT_MAX_FRAME_SIZE..=MAX_FRAME_SIZE_LIMIT).contains(&value) =>
        {
            Err(conn(ErrorCode::PROTOCOL_ERROR))
        }
        _ => Ok(()),
    }
}

/// Like `split_at`, but returns `None` instead of panicking when `mid` is too large.
fn split_at_checked(b: &[u8], mid: usize) -> Option<(&[u8], &[u8])> {
    (mid <= b.len()).then(|| b.split_at(mid))
}

/// Writes a frame header after validating the values. Nothing is written on error.
fn write_header(
    out: &mut Vec<u8>,
    len: usize,
    ty: u8,
    fl: u8,
    sid: StreamId,
) -> Result<(), EncodeError> {
    if len > MAX_FRAME_SIZE_LIMIT as usize {
        return Err(EncodeError::PayloadTooLarge);
    }
    if sid > MAX_STREAM_ID {
        return Err(EncodeError::InvalidStreamId);
    }
    out.reserve(FRAME_HEADER_LEN + len);
    out.extend_from_slice(&(len as u32).to_be_bytes()[1..]);
    out.push(ty);
    out.push(fl);
    out.extend_from_slice(&sid.to_be_bytes());
    Ok(())
}
