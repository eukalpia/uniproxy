//! A blocking HTTP/2 client (h2c prior knowledge) for tests.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream as StdStream};
use std::time::Duration;

use uniproxy_h2::frame::{self, Frame, decode_frame, encode_data, encode_headers, encode_settings, encode_settings_ack};
use uniproxy_h2::hpack::{DecodeLimits, Decoder, Encoder, Indexing};

#[derive(Debug, Default, Clone)]
pub struct H2Resp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub reset: bool,
}

impl H2Resp {
    pub fn header(&self, n: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str())
    }
}

/// A tiny blocking HTTP/2 client: one connection, several requests (one per stream). It keeps
/// to the windows the server grants, and grants window for every byte it reads.
pub struct Client {
    pub s: StdStream,
    enc: Encoder,
    dec: Decoder,
    pending: Vec<u8>,
    next: u32,
    /// What the server allows us to send: the connection, and each stream.
    window: i64,
    stream_windows: HashMap<u32, i64>,
    /// Responses so far, with whether they are complete.
    responses: HashMap<u32, (H2Resp, bool)>,
}

/// The initial window of RFC 9113, which our server keeps.
const WINDOW: i64 = 65_535;

impl Client {
    pub fn connect(addr: SocketAddr) -> Client {
        let mut s = StdStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        encode_settings(&mut out, &[]).unwrap();
        s.write_all(&out).unwrap();
        Client {
            s,
            enc: Encoder::new(4096),
            dec: Decoder::new(4096),
            pending: Vec::new(),
            next: 1,
            window: WINDOW,
            stream_windows: HashMap::new(),
            responses: HashMap::new(),
        }
    }

    /// Opens the windows as far as the protocol allows.
    pub fn grant_everything(&mut self) {
        let mut out = Vec::new();
        encode_settings(&mut out, &[(frame::setting_id::INITIAL_WINDOW_SIZE, frame::MAX_WINDOW_SIZE)]).unwrap();
        frame::encode_window_update(&mut out, 0, frame::MAX_WINDOW_SIZE - WINDOW as u32).unwrap();
        self.s.write_all(&out).unwrap();
    }

    pub fn send(&mut self, method: &str, authority: &str, path: &str, extra: &[(&str, &str)], body: Option<&[u8]>) -> u32 {
        let sid = self.head(method, authority, path, extra, body.is_none());
        if let Some(b) = body {
            self.data(sid, b, true);
        }
        sid
    }

    /// Sends the head of a request; its body follows with [`Client::data`] unless `end`.
    pub fn head(&mut self, method: &str, authority: &str, path: &str, extra: &[(&str, &str)], end: bool) -> u32 {
        let sid = self.next;
        self.next += 2;
        let mut fields: Vec<(&[u8], &[u8], Indexing)> = vec![
            (b":method", method.as_bytes(), Indexing::Incremental),
            (b":scheme", b"http", Indexing::Incremental),
            (b":authority", authority.as_bytes(), Indexing::Incremental),
            (b":path", path.as_bytes(), Indexing::Incremental),
        ];
        for (n, v) in extra {
            fields.push((n.as_bytes(), v.as_bytes(), Indexing::Incremental));
        }
        let mut block = Vec::new();
        self.enc.encode(fields, &mut block);
        let mut out = Vec::new();
        encode_headers(&mut out, sid, end, true, None, &block).unwrap();
        self.s.write_all(&out).unwrap();
        self.stream_windows.insert(sid, WINDOW);
        self.responses.insert(sid, (H2Resp::default(), false));
        sid
    }

    /// Sends body bytes as the windows allow; stops when the server has answered already.
    pub fn data(&mut self, sid: u32, mut body: &[u8], end: bool) {
        while !body.is_empty() {
            let n = self.writable(sid).min(body.len()).min(16_000);
            if n == 0 {
                if self.responses[&sid].1 {
                    return;
                }
                self.receive();
                continue;
            }
            self.push(sid, &body[..n], false);
            body = &body[n..];
        }
        if end {
            self.push(sid, &[], true);
        }
    }

    /// Gives stream `sid` up.
    pub fn reset(&mut self, sid: u32) {
        let mut out = Vec::new();
        frame::encode_rst_stream(&mut out, sid, uniproxy_h2::ErrorCode::CANCEL).unwrap();
        self.s.write_all(&out).unwrap();
    }

    /// Reads until `n` bytes of the response body are here, or it ends.
    pub fn read_part(&mut self, sid: u32, n: usize) -> Vec<u8> {
        while self.responses[&sid].0.body.len() < n && !self.responses[&sid].1 {
            self.receive();
        }
        self.responses[&sid].0.body.clone()
    }

    /// How many body bytes the server takes on this stream now.
    pub fn writable(&self, sid: u32) -> usize {
        self.window.min(self.stream_windows[&sid]).max(0) as usize
    }

    fn push(&mut self, sid: u32, data: &[u8], end: bool) {
        let mut out = Vec::new();
        encode_data(&mut out, sid, end, data).unwrap();
        self.s.write_all(&out).unwrap();
        self.window -= data.len() as i64;
        *self.stream_windows.get_mut(&sid).unwrap() -= data.len() as i64;
    }

    /// Reads frames until stream `sid` ends.
    pub fn read(&mut self, sid: u32) -> H2Resp {
        loop {
            self.frames();
            if self.responses[&sid].1 {
                return self.responses[&sid].0.clone();
            }
            self.receive();
        }
    }

    fn receive(&mut self) {
        let mut b = [0u8; 65536];
        let n = self.s.read(&mut b).expect("read");
        assert!(n > 0, "the connection was closed");
        self.pending.extend_from_slice(&b[..n]);
        self.frames();
    }

    /// Handles every complete frame that has arrived.
    fn frames(&mut self) {
        while let Some((_, used)) = decode_frame(&self.pending, 1 << 24).unwrap() {
            let bytes: Vec<u8> = self.pending.drain(..used).collect();
            let (f, _) = decode_frame(&bytes, 1 << 24).unwrap().unwrap();
            let mut out = Vec::new();
            match f {
                Frame::Settings { ack: false, .. } => encode_settings_ack(&mut out).unwrap(),
                Frame::WindowUpdate { stream_id: 0, increment } => self.window += i64::from(increment),
                Frame::WindowUpdate { stream_id, increment } => {
                    *self.stream_windows.get_mut(&stream_id).unwrap() += i64::from(increment);
                }
                Frame::Headers { stream_id, end_stream, block, .. } => {
                    let mut hs = Vec::new();
                    self.dec
                        .decode(block, &DecodeLimits::default(), &mut |n: &[u8], v: &[u8], _| {
                            hs.push((String::from_utf8_lossy(n).into_owned(), String::from_utf8_lossy(v).into_owned()))
                        })
                        .unwrap();
                    let (r, done) = self.responses.get_mut(&stream_id).unwrap();
                    if r.status == 0 {
                        r.status = hs.iter().find(|(n, _)| n == ":status").unwrap().1.parse().unwrap();
                        r.headers = hs;
                    }
                    *done |= end_stream;
                }
                Frame::Data { stream_id, end_stream, data, flow_len } => {
                    let (r, done) = self.responses.get_mut(&stream_id).unwrap();
                    r.body.extend_from_slice(data);
                    *done |= end_stream;
                    if flow_len > 0 {
                        frame::encode_window_update(&mut out, 0, flow_len).unwrap();
                        if !end_stream {
                            frame::encode_window_update(&mut out, stream_id, flow_len).unwrap();
                        }
                    }
                }
                Frame::RstStream { stream_id, .. } => {
                    let (r, done) = self.responses.get_mut(&stream_id).unwrap();
                    r.reset |= !*done;
                    *done = true;
                }
                _ => {}
            }
            // The server may have closed already; the next read tells.
            let _ = self.s.write_all(&out);
        }
    }
}
