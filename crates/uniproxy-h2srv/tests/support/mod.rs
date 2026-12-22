//! Test client and output parser, built only from the codec's encoders and
//! decoders. It shares no state machine with the server under test.
#![allow(dead_code, unused_imports)]

use uniproxy_h2::frame::{
    self, Frame, encode_continuation, encode_data, encode_headers, encode_ping, encode_rst_stream,
    encode_settings, encode_settings_ack, encode_window_update, flags, frame_type, setting_id,
};
use uniproxy_h2::hpack::{DecodeLimits, Decoder, Encoder, Indexing};

pub use uniproxy_h2::ErrorCode;
pub use uniproxy_h2srv::{AbuseLimits, ConnError, Connection, Event, SendError, ServerSettings};

pub const PREFACE: &[u8; 24] = uniproxy_h2::preface::CLIENT_PREFACE;

pub const POST: &[(&[u8], &[u8])] = &[
    (b":method", b"POST"),
    (b":scheme", b"https"),
    (b":path", b"/upload"),
    (b":authority", b"example.test"),
];

pub const RESPONSE_200: &[(&[u8], &[u8])] = &[(b":status", b"200")];

pub const GET: &[(&[u8], &[u8])] = &[
    (b":method", b"GET"),
    (b":scheme", b"https"),
    (b":path", b"/"),
    (b":authority", b"example.test"),
];

/// Owned copy of one server frame, for assertions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Out {
    Data {
        stream: u32,
        end_stream: bool,
        data: Vec<u8>,
    },
    Headers {
        stream: u32,
        end_stream: bool,
        end_headers: bool,
        block: Vec<u8>,
    },
    Continuation {
        stream: u32,
        end_headers: bool,
        block: Vec<u8>,
    },
    RstStream {
        stream: u32,
        code: u32,
    },
    Settings {
        ack: bool,
        values: Vec<(u16, u32)>,
    },
    Ping {
        ack: bool,
        opaque: [u8; 8],
    },
    GoAway {
        last_stream_id: u32,
        code: u32,
    },
    WindowUpdate {
        stream: u32,
        increment: u32,
    },
    Other(u8),
}

/// Parses every frame in `buf`. Panics if the server wrote a malformed frame.
pub fn parse_out(mut buf: &[u8]) -> Vec<Out> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        let (frame, used) = frame::decode_frame(buf, frame::MAX_FRAME_SIZE_LIMIT)
            .expect("server wrote a valid frame")
            .expect("server wrote a complete frame");
        out.push(match frame {
            Frame::Data {
                stream_id,
                end_stream,
                data,
                ..
            } => Out::Data {
                stream: stream_id,
                end_stream,
                data: data.to_vec(),
            },
            Frame::Headers {
                stream_id,
                end_stream,
                end_headers,
                block,
                ..
            } => Out::Headers {
                stream: stream_id,
                end_stream,
                end_headers,
                block: block.to_vec(),
            },
            Frame::Continuation {
                stream_id,
                end_headers,
                block,
            } => Out::Continuation {
                stream: stream_id,
                end_headers,
                block: block.to_vec(),
            },
            Frame::RstStream { stream_id, code } => Out::RstStream {
                stream: stream_id,
                code: code.0,
            },
            Frame::Settings { ack, settings } => Out::Settings {
                ack,
                values: settings.iter().collect(),
            },
            Frame::Ping { ack, opaque } => Out::Ping { ack, opaque },
            Frame::GoAway {
                last_stream_id,
                code,
                ..
            } => Out::GoAway {
                last_stream_id,
                code: code.0,
            },
            Frame::WindowUpdate {
                stream_id,
                increment,
            } => Out::WindowUpdate {
                stream: stream_id,
                increment,
            },
            _ => Out::Other(0),
        });
        buf = &buf[used..];
    }
    out
}

/// Takes all pending output from the server and parses it.
pub fn take_output(conn: &mut Connection) -> Vec<Out> {
    let bytes = conn.pending_output().to_vec();
    conn.consume_output(bytes.len());
    parse_out(&bytes)
}

/// Takes all pending output as raw bytes.
pub fn take_raw(conn: &mut Connection) -> Vec<u8> {
    let bytes = conn.pending_output().to_vec();
    conn.consume_output(bytes.len());
    bytes
}

/// Drains the event queue as an application that is done with body bytes at once.
pub fn events(conn: &mut Connection) -> Vec<Event> {
    std::iter::from_fn(|| take(conn)).collect()
}

/// The next event; body bytes are consumed.
pub fn take(conn: &mut Connection) -> Option<Event> {
    let ev = conn.poll_event()?;
    if let Event::Data { stream, data, .. } = &ev {
        conn.consumed(*stream, data.len());
    }
    Some(ev)
}

/// Feeds `bytes` and asserts that all of them were consumed.
pub fn feed_all(conn: &mut Connection, bytes: &[u8]) -> Result<(), ConnError> {
    let n = conn.feed(bytes, 0)?;
    assert_eq!(n, bytes.len(), "connection stopped consuming early");
    Ok(())
}

/// Client side: HPACK state plus frame builders. Each builder returns the bytes
/// of one or more complete frames.
pub struct Client {
    enc: Encoder,
    dec: Decoder,
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

impl Client {
    pub fn new() -> Self {
        Self {
            enc: Encoder::new(4096),
            dec: Decoder::new(4096),
        }
    }

    pub fn encoder(&mut self) -> &mut Encoder {
        &mut self.enc
    }

    /// The client preface followed by an empty SETTINGS frame.
    pub fn preface() -> Vec<u8> {
        let mut out = PREFACE.to_vec();
        out.extend(Self::settings(&[]));
        out
    }

    pub fn settings(values: &[(u16, u32)]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_settings(&mut out, values).expect("settings fit");
        out
    }

    pub fn settings_ack() -> Vec<u8> {
        let mut out = Vec::new();
        encode_settings_ack(&mut out).expect("ack fits");
        out
    }

    /// HPACK-encodes a header block with incremental indexing.
    pub fn block(&mut self, fields: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut block = Vec::new();
        self.enc.encode(
            fields.iter().map(|&(n, v)| (n, v, Indexing::Incremental)),
            &mut block,
        );
        block
    }

    /// One HEADERS frame with END_HEADERS.
    pub fn headers(&mut self, stream: u32, fields: &[(&[u8], &[u8])], end_stream: bool) -> Vec<u8> {
        let block = self.block(fields);
        let mut out = Vec::new();
        encode_headers(&mut out, stream, end_stream, true, None, &block).expect("headers fit");
        out
    }

    /// HEADERS without END_HEADERS, then CONTINUATION frames of at most `chunk`
    /// block bytes each, the last one with END_HEADERS.
    pub fn headers_split(
        &mut self,
        stream: u32,
        fields: &[(&[u8], &[u8])],
        end_stream: bool,
        chunk: usize,
    ) -> Vec<u8> {
        let block = self.block(fields);
        let mut out = Vec::new();
        let parts: Vec<&[u8]> = block.chunks(chunk).collect();
        let first = parts[0];
        encode_headers(&mut out, stream, end_stream, parts.len() == 1, None, first)
            .expect("headers fit");
        for (i, part) in parts.iter().enumerate().skip(1) {
            encode_continuation(&mut out, stream, i + 1 == parts.len(), part)
                .expect("continuation fits");
        }
        out
    }

    pub fn data(stream: u32, data: &[u8], end_stream: bool) -> Vec<u8> {
        let mut out = Vec::new();
        encode_data(&mut out, stream, end_stream, data).expect("data fits");
        out
    }

    pub fn rst(stream: u32, code: ErrorCode) -> Vec<u8> {
        let mut out = Vec::new();
        encode_rst_stream(&mut out, stream, code).expect("rst fits");
        out
    }

    pub fn window_update(stream: u32, increment: u32) -> Vec<u8> {
        let mut out = Vec::new();
        encode_window_update(&mut out, stream, increment).expect("wu fits");
        out
    }

    pub fn ping(opaque: [u8; 8]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_ping(&mut out, false, opaque).expect("ping fits");
        out
    }

    /// A frame with arbitrary type, flags and payload.
    pub fn raw(frame_type: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        frame::FrameHeader {
            length: payload.len() as u32,
            frame_type,
            flags,
            stream_id: stream,
        }
        .encode(&mut out)
        .expect("header fits");
        out.extend_from_slice(payload);
        out
    }

    /// DATA with padding: Pad Length, data, then `pad` zero bytes.
    pub fn padded_data(stream: u32, data: &[u8], pad: u8, end_stream: bool) -> Vec<u8> {
        let mut payload = vec![pad];
        payload.extend_from_slice(data);
        payload.extend(std::iter::repeat_n(0u8, usize::from(pad)));
        let mut fl = flags::PADDED;
        if end_stream {
            fl |= flags::END_STREAM;
        }
        Self::raw(frame_type::DATA, fl, stream, &payload)
    }

    /// Decodes a header block sent by the server.
    pub fn decode(&mut self, block: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut out = Vec::new();
        self.dec
            .decode(block, &DecodeLimits::default(), &mut |n, v, _| {
                out.push((n.to_vec(), v.to_vec()));
            })
            .expect("server block decodes");
        out
    }
}

/// Returns the `(name, value)` pairs of a field list as owned bytes.
pub fn fields(list: &[(&str, &str)]) -> Vec<(Vec<u8>, Vec<u8>)> {
    list.iter()
        .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec()))
        .collect()
}

/// A server with default settings, or with `f` applied to them.
pub fn server_with(f: impl FnOnce(&mut ServerSettings)) -> Connection {
    let mut s = ServerSettings::default();
    f(&mut s);
    Connection::new(s)
}

/// Performs the preface and SETTINGS exchange. Returns the server output
/// (its SETTINGS, the connection WINDOW_UPDATE, and the ACK of ours).
pub fn handshake(conn: &mut Connection) -> Vec<Out> {
    feed_all(conn, &Client::preface()).expect("handshake accepted");
    let out = take_output(conn);
    assert!(
        out.iter()
            .any(|o| matches!(o, Out::Settings { ack: false, .. })),
        "server sends its SETTINGS"
    );
    out
}

/// Sends `total` bytes of DATA on `stream` in frames of at most `chunk` bytes.
/// Returns the frames as one buffer; the last frame carries END_STREAM if `end`.
pub fn body_frames(stream: u32, total: usize, chunk: usize, end: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut left = total;
    while left > 0 {
        let n = left.min(chunk);
        left -= n;
        let last = left == 0 && end;
        out.extend(Client::data(stream, &vec![b'x'; n], last));
    }
    if total == 0 && end {
        out.extend(Client::data(stream, &[], true));
    }
    out
}

/// Returns the first GOAWAY code in `out`, if any.
pub fn goaway_code(out: &[Out]) -> Option<u32> {
    out.iter().find_map(|o| match o {
        Out::GoAway { code, .. } => Some(*code),
        _ => None,
    })
}

/// Returns the RST_STREAM code for `stream` in `out`, if any.
pub fn rst_code(out: &[Out], stream: u32) -> Option<u32> {
    out.iter().find_map(|o| match o {
        Out::RstStream { stream: s, code } if *s == stream => Some(*code),
        _ => None,
    })
}

pub const ENHANCE_YOUR_CALM: u32 = 0xb;
pub const PROTOCOL_ERROR: u32 = 0x1;
pub const FLOW_CONTROL_ERROR: u32 = 0x3;
pub const STREAM_CLOSED: u32 = 0x5;
pub const FRAME_SIZE_ERROR: u32 = 0x6;
pub const REFUSED_STREAM: u32 = 0x7;
pub const COMPRESSION_ERROR: u32 = 0x9;
pub const NO_ERROR: u32 = 0x0;
