//! An in-memory transport for a client and a server machine. It moves what one side queues to the
//! other, cut into pieces of a size the test chooses, and drops nothing.

use std::collections::VecDeque;

use bytes::Bytes;
use uniproxy_h3::{ConnError, Connection, ErrorCode, Event, HeaderField, Output, Settings};

/// Offers `data` once, and tells how much of it was taken.
pub fn feed(conn: &mut Connection, stream: u64, data: &[u8], fin: bool, now_ms: u64) -> Result<usize, ConnError> {
    let mut rest = Bytes::copy_from_slice(data);
    conn.recv(stream, &mut rest, fin, now_ms)?;
    Ok(data.len() - rest.len())
}

/// One thing that the transport delivers to the other side.
#[derive(Clone, Debug)]
pub enum Op {
    Data { stream: u64, data: Bytes, fin: bool },
    Reset { stream: u64, code: ErrorCode },
    Stop { stream: u64, code: ErrorCode },
}

/// Two machines and what they said to each other.
pub struct Link {
    pub client: Connection,
    pub server: Connection,
    /// Every event of the client, in order.
    pub c_events: Vec<Event>,
    /// Every event of the server, in order.
    pub s_events: Vec<Event>,
    /// The code of a CONNECTION_CLOSE each side queued.
    pub c_closed: Option<ErrorCode>,
    pub s_closed: Option<ErrorCode>,
    to_server: VecDeque<Op>,
    to_client: VecDeque<Op>,
    /// A failed `recv` (the receiving side closed).
    pub last_error: Option<ConnError>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Client,
    Server,
}

impl Link {
    pub fn new(client: Settings, server: Settings) -> Self {
        Self {
            client: Connection::client(client),
            server: Connection::server(server),
            c_events: Vec::new(),
            s_events: Vec::new(),
            c_closed: None,
            s_closed: None,
            to_server: VecDeque::new(),
            to_client: VecDeque::new(),
            last_error: None,
        }
    }

    pub fn defaults() -> Self {
        Self::new(Settings::client(), Settings::default())
    }

    /// Moves everything until nothing is queued. `cut` gives the size of each piece of data.
    pub fn pump_with(&mut self, cut: &mut dyn FnMut() -> usize) {
        for _ in 0..1_000_000 {
            self.collect(Side::Client);
            self.collect(Side::Server);
            self.drain_events();
            let moved = self.deliver_one(Side::Server, cut) | self.deliver_one(Side::Client, cut);
            self.drain_events();
            if !moved && self.to_server.is_empty() && self.to_client.is_empty() {
                return;
            }
        }
        panic!("the exchange did not settle");
    }

    /// Moves everything in whole pieces.
    pub fn pump(&mut self) {
        self.pump_with(&mut || usize::MAX);
    }

    /// Queues bytes that the application of the server has given to the transport itself.
    pub fn server_wrote(&mut self, stream: u64, data: impl Into<Bytes>) {
        self.collect(Side::Server);
        self.to_client.push_back(Op::Data { stream, data: data.into(), fin: false });
    }

    fn collect(&mut self, from: Side) {
        loop {
            let (conn, queue, closed) = match from {
                Side::Client => (&mut self.client, &mut self.to_server, &mut self.c_closed),
                Side::Server => (&mut self.server, &mut self.to_client, &mut self.s_closed),
            };
            let Some(out) = conn.poll_output() else {
                return;
            };
            match out {
                Output::Open { .. } => {}
                Output::Data { stream, data, fin } => queue.push_back(Op::Data { stream, data, fin }),
                Output::Reset { stream, code } => queue.push_back(Op::Reset { stream, code }),
                Output::StopSending { stream, code } => queue.push_back(Op::Stop { stream, code }),
                Output::Close { code, .. } => *closed = Some(code),
            }
        }
    }

    fn drain_events(&mut self) {
        while let Some(e) = self.client.poll_event() {
            self.c_events.push(e);
        }
        while let Some(e) = self.server.poll_event() {
            self.s_events.push(e);
        }
    }

    /// Delivers the first queued op towards `to`. Returns whether something moved.
    fn deliver_one(&mut self, to: Side, cut: &mut dyn FnMut() -> usize) -> bool {
        let (queue, conn) = match to {
            Side::Server => (&mut self.to_server, &mut self.server),
            Side::Client => (&mut self.to_client, &mut self.client),
        };
        let Some(op) = queue.pop_front() else {
            return false;
        };
        match op {
            Op::Data { stream, data, fin } => {
                let n = cut().clamp(1, data.len().max(1)).min(data.len());
                let whole = n == data.len();
                let offered_fin = fin && whole;
                match feed(conn, stream, &data[..n], offered_fin, 0) {
                    Ok(taken) => {
                        let done = taken == n && whole;
                        if !done {
                            let rest = data.slice(taken..);
                            queue.push_front(Op::Data {
                                stream,
                                data: rest,
                                fin,
                            });
                        }
                    }
                    Err(e) => self.last_error = Some(e),
                }
            }
            Op::Reset { stream, code } => {
                if let Err(e) = conn.on_reset(stream, code, 0) {
                    self.last_error = Some(e);
                }
            }
            Op::Stop { stream, code } => {
                if let Err(e) = conn.on_stop_sending(stream, code, 0) {
                    self.last_error = Some(e);
                }
            }
        }
        true
    }

    /// Events of the client about one stream.
    pub fn client_events_of(&self, stream: u64) -> Vec<&Event> {
        self.c_events.iter().filter(|e| event_stream(e) == Some(stream)).collect()
    }

    /// Events of the server with the stream id.
    pub fn server_events_of(&self, stream: u64) -> Vec<&Event> {
        self.s_events.iter().filter(|e| event_stream(e) == Some(stream)).collect()
    }
}

/// The stream an event is about, if it is about one.
pub fn event_stream(e: &Event) -> Option<u64> {
    match e {
        Event::Request { stream, .. }
        | Event::Response { stream, .. }
        | Event::Data { stream, .. }
        | Event::Trailers { stream, .. }
        | Event::Reset { stream, .. }
        | Event::Stopped { stream, .. } => Some(*stream),
        Event::GoAway { .. } | Event::ConnectionError { .. } => None,
    }
}

/// A header field list from borrowed pairs.
pub fn fields(list: &[(&str, &str)]) -> Vec<HeaderField> {
    list.iter()
        .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec()))
        .collect()
}

/// Borrowed pairs of an owned list.
pub fn pairs(list: &[HeaderField]) -> Vec<(&[u8], &[u8])> {
    list.iter().map(|(n, v)| (n.as_slice(), v.as_slice())).collect()
}

/// The fields of a plain GET request.
pub fn get_request() -> Vec<HeaderField> {
    fields(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.test"),
        (":path", "/"),
    ])
}

/// A cut function that gives pieces of pseudo-random sizes from a seed (a small LCG, so the
/// sizes repeat for the same seed).
pub fn seeded(seed: u64) -> impl FnMut() -> usize {
    let mut state = seed | 1;
    move || {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        1 + ((state >> 33) % 17) as usize
    }
}

/// Hand-made bytes, for a peer that does not follow the machine's rules.
pub mod raw {
    use uniproxy_h3::{Connection, Output};

    pub const DATA_T: u64 = 0x00;
    pub const HEADERS_T: u64 = 0x01;
    pub const CANCEL_PUSH_T: u64 = 0x03;
    pub const SETTINGS_T: u64 = 0x04;
    pub const GOAWAY_T: u64 = 0x07;
    pub const MAX_PUSH_ID_T: u64 = 0x0d;

    /// A frame with a one-byte length (payloads below 64 bytes) or a two-byte one.
    pub fn frame(ftype: u64, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        push_varint(&mut out, ftype);
        push_varint(&mut out, payload.len() as u64);
        out.extend_from_slice(payload);
        out
    }

    /// The QUIC varint of `v`.
    pub fn push_varint(out: &mut Vec<u8>, v: u64) {
        if v < 64 {
            out.push(v as u8);
        } else if v < 1 << 14 {
            out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
        } else {
            out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
        }
    }

    /// The outputs a machine has queued, all of them.
    pub fn drain_outputs(c: &mut Connection) -> Vec<Output> {
        let mut all = Vec::new();
        while let Some(o) = c.poll_output() {
            all.push(o);
        }
        all
    }

    /// A literal field line with a literal name and value, no Huffman (RFC 9204 section 4.5.6).
    /// Name lengths of 7 and more continue in the prefix integer.
    pub fn literal_field(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
        prefixed(out, 0x20, 3, name.len());
        out.extend_from_slice(name);
        prefixed(out, 0x00, 7, value.len());
        out.extend_from_slice(value);
    }

    fn prefixed(out: &mut Vec<u8>, high: u8, bits: u8, mut v: usize) {
        let max = (1usize << bits) - 1;
        if v < max {
            out.push(high | v as u8);
            return;
        }
        out.push(high | max as u8);
        v -= max;
        while v >= 128 {
            out.push((v % 128) as u8 | 0x80);
            v /= 128;
        }
        out.push(v as u8);
    }

    /// A field section of regular fields only (trailers, or a block with no pseudo-headers).
    pub fn field_block(name: &[u8], value: &[u8]) -> Vec<u8> {
        let mut b = vec![0x00, 0x00];
        literal_field(&mut b, name, value);
        b
    }

    /// The field section of a GET with `:scheme https` and `:path /`, then one literal field.
    /// It has no `:authority`, which is allowed.
    pub fn request_block_with_literal(name: &[u8], value: &[u8]) -> Vec<u8> {
        let mut b = vec![0x00, 0x00, 0xd1, 0xd7, 0xc1];
        literal_field(&mut b, name, value);
        b
    }
}

/// A QPACK field section with `:status` `code`, as a literal with the static name index 25.
pub fn status_block(code: u16) -> Vec<u8> {
    let digits = code.to_string();
    let mut b = vec![0x00, 0x00, 0x5f, 0x0a, digits.len() as u8];
    b.extend_from_slice(digits.as_bytes());
    b
}
