//! Frame envelope (SPOE.txt 3.2): a 4-byte big-endian length, then the type (1 byte), flags
//! (4 bytes), stream-id (varint), frame-id (varint), and the payload. The length counts
//! everything after the prefix.

use crate::error::Error;
use crate::varint::encode_varint;
use crate::wire::Reader;

/// FIN: the final fragment of a payload. HAProxy 3.x requires it on every frame.
pub const FLAG_FIN: u32 = 0x1;
/// ABORT: cancel the processing of the frame. Recognised but not acted on, as in HAProxy 3.x.
pub const FLAG_ABORT: u32 = 0x2;

/// The smallest possible frame body: type, 4 flag bytes, and one byte for each varint.
const MIN_BODY: usize = 1 + 4 + 1 + 1;

/// SPOP frame types (SPOE.txt 3.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    /// HAPROXY-HELLO, sent by HAProxy when it opens a connection.
    HaproxyHello = 1,
    /// HAPROXY-DISCONNECT, sent by HAProxy to close or in reply to AGENT-DISCONNECT.
    HaproxyDisconnect = 2,
    /// NOTIFY, sent by HAProxy with the messages of an event.
    Notify = 3,
    /// AGENT-HELLO, reply to HAPROXY-HELLO.
    AgentHello = 101,
    /// AGENT-DISCONNECT, sent by an agent before it closes.
    AgentDisconnect = 102,
    /// ACK, reply to NOTIFY.
    Ack = 103,
}

impl FrameType {
    /// The type id, or `None` for ids outside the table.
    pub fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            1 => FrameType::HaproxyHello,
            2 => FrameType::HaproxyDisconnect,
            3 => FrameType::Notify,
            101 => FrameType::AgentHello,
            102 => FrameType::AgentDisconnect,
            103 => FrameType::Ack,
            _ => return None,
        })
    }
}

/// A decoded frame. `frame_type` is kept raw so that unknown types can be skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// The raw type id.
    pub frame_type: u8,
    /// The 4-byte flags field.
    pub flags: u32,
    /// Stream identifier (0 for HELLO and DISCONNECT frames).
    pub stream_id: u64,
    /// Frame identifier inside the stream (0 for HELLO and DISCONNECT frames).
    pub frame_id: u64,
    /// Everything after the header.
    pub payload: Vec<u8>,
}

impl Frame {
    /// The known frame type, if any.
    pub fn kind(&self) -> Option<FrameType> {
        FrameType::from_u8(self.frame_type)
    }

    /// Whether the FIN flag is set.
    pub fn has_fin(&self) -> bool {
        self.flags & FLAG_FIN != 0
    }
}

/// Encodes one complete frame, including the length prefix.
pub fn encode_frame(
    kind: FrameType,
    flags: u32,
    stream_id: u64,
    frame_id: u64,
    payload: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut out = vec![0u8; 4];
    out.push(kind as u8);
    out.extend_from_slice(&flags.to_be_bytes());
    encode_varint(stream_id, &mut out);
    encode_varint(frame_id, &mut out);
    out.extend_from_slice(payload);
    let body = out.len() - 4;
    let len = u32::try_from(body).map_err(|_| Error::FrameTooBig {
        len: body as u64,
        max: u32::MAX,
    })?;
    out[..4].copy_from_slice(&len.to_be_bytes());
    Ok(out)
}

/// Reassembles frames from a byte stream and enforces the length limit.
///
/// The length is checked as soon as the 4-byte prefix is complete, so an oversized frame is
/// refused without waiting for its body. A length error cannot be resynchronised and repeats
/// on every call. A malformed header inside a correctly sized frame consumes that frame and
/// is reported once; decoding continues with the next frame.
#[derive(Debug)]
pub struct FrameDecoder {
    buf: Vec<u8>,
    start: usize,
    max_frame_size: u32,
    poisoned: Option<Error>,
}

impl FrameDecoder {
    /// A decoder that accepts frames up to `max_frame_size` bytes (length prefix excluded).
    pub fn new(max_frame_size: u32) -> Self {
        Self {
            buf: Vec::new(),
            start: 0,
            max_frame_size,
            poisoned: None,
        }
    }

    /// Changes the limit, for example after the handshake negotiated a smaller one.
    pub fn set_max_frame_size(&mut self, max_frame_size: u32) {
        self.max_frame_size = max_frame_size;
    }

    /// The limit in force.
    pub fn max_frame_size(&self) -> u32 {
        self.max_frame_size
    }

    /// Whether a length error has made the stream unusable.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned.is_some()
    }

    /// Appends received bytes. Ignored once the decoder is poisoned.
    pub fn push(&mut self, bytes: &[u8]) {
        if self.poisoned.is_none() {
            self.buf.extend_from_slice(bytes);
        }
    }

    /// The next complete frame, `Ok(None)` if more bytes are needed.
    pub fn next_frame(&mut self) -> Result<Option<Frame>, Error> {
        if let Some(err) = &self.poisoned {
            return Err(err.clone());
        }
        let avail = &self.buf[self.start..];
        if avail.len() < 4 {
            return Ok(None);
        }
        let mut prefix = [0u8; 4];
        prefix.copy_from_slice(&avail[..4]);
        let len = u32::from_be_bytes(prefix);
        if len > self.max_frame_size {
            let err = Error::FrameTooBig {
                len: u64::from(len),
                max: self.max_frame_size,
            };
            self.poisoned = Some(err.clone());
            return Err(err);
        }
        let total = 4 + len as usize;
        if avail.len() < total {
            return Ok(None);
        }
        let parsed = parse_body(&avail[4..total]);
        self.start += total;
        self.compact();
        parsed.map(Some)
    }

    fn compact(&mut self) {
        if self.start == self.buf.len() {
            self.buf.clear();
            self.start = 0;
        } else if self.start > 4096 && self.start * 2 > self.buf.len() {
            self.buf.drain(..self.start);
            self.start = 0;
        }
    }
}

fn parse_body(body: &[u8]) -> Result<Frame, Error> {
    if body.len() < MIN_BODY {
        return Err(Error::Malformed("frame shorter than its header"));
    }
    let mut r = Reader::new(body);
    let frame_type = r.u8()?;
    let flags = r.u32_be()?;
    let stream_id = r.varint()?;
    let frame_id = r.varint()?;
    Ok(Frame {
        frame_type,
        flags,
        stream_id,
        frame_id,
        payload: r.rest().to_vec(),
    })
}
