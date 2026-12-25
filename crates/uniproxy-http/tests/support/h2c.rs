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
    /// That of the first head: another one if an interim response came before the answer.
    pub first_status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub trailers: Vec<(String, String)>,
    /// The code of a reset that came before the end of the response.
    pub reset: Option<uniproxy_h2::ErrorCode>,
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
    /// Frames that wait to be written together.
    held: Option<Vec<u8>>,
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
            held: None,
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
        self.held = Some(Vec::new());
        let sid = self.head(method, authority, path, extra, body.is_none());
        if let Some(b) = body {
            self.data(sid, b, true);
        }
        self.release();
        sid
    }

    fn write(&mut self, out: &[u8]) {
        match &mut self.held {
            Some(held) => held.extend_from_slice(out),
            None => self.s.write_all(out).unwrap(),
        }
    }

    /// Writes the frames that were held back, in one go.
    fn release(&mut self) {
        if let Some(held) = self.held.take() {
            self.s.write_all(&held).unwrap();
        }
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
        self.write(&out);
        self.stream_windows.insert(sid, WINDOW);
        self.responses.insert(sid, (H2Resp::default(), false));
        sid
    }

    /// Ends a request with trailers.
    pub fn trailers(&mut self, sid: u32, fields: &[(&str, &str)]) {
        let mut block = Vec::new();
        self.enc.encode(fields.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes(), Indexing::Incremental)), &mut block);
        let mut out = Vec::new();
        encode_headers(&mut out, sid, true, true, None, &block).unwrap();
        self.s.write_all(&out).unwrap();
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

    /// Waits for the head of the response.
    pub fn status(&mut self, sid: u32) -> u16 {
        while self.responses[&sid].0.status == 0 && !self.responses[&sid].1 {
            self.receive();
        }
        self.responses[&sid].0.status
    }

    /// How many body bytes the server takes on this stream now.
    pub fn writable(&self, sid: u32) -> usize {
        self.window.min(self.stream_windows[&sid]).max(0) as usize
    }

    fn push(&mut self, sid: u32, data: &[u8], end: bool) {
        let mut out = Vec::new();
        encode_data(&mut out, sid, end, data).unwrap();
        self.write(&out);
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

    /// Whether the proxy ends the connection, whatever comes before.
    pub fn closed(&mut self) -> bool {
        let mut b = [0u8; 65536];
        loop {
            match self.s.read(&mut b) {
                Ok(0) => return true,
                Ok(_) => {}
                Err(e) => return !super::is_late(&e),
            }
        }
    }

    /// The same, and this client answers what it is asked meanwhile.
    pub fn answers_until_closed(&mut self) -> bool {
        let mut b = [0u8; 65536];
        loop {
            self.frames();
            match self.s.read(&mut b) {
                Ok(0) => return true,
                Ok(n) => self.pending.extend_from_slice(&b[..n]),
                Err(e) => return !super::is_late(&e),
            }
        }
    }

    fn receive(&mut self) {
        self.release();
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
                Frame::Ping { ack: false, opaque } => frame::encode_ping(&mut out, true, opaque).unwrap(),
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
                    match hs.iter().find(|(n, _)| n == ":status") {
                        Some((_, status)) => {
                            r.status = status.parse().unwrap();
                            if r.first_status == 0 {
                                r.first_status = r.status;
                            }
                            r.headers = hs;
                        }
                        None => r.trailers = hs,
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
                Frame::RstStream { stream_id, code: error_code } => {
                    let (r, done) = self.responses.get_mut(&stream_id).unwrap();
                    if !*done {
                        r.reset = Some(error_code);
                    }
                    *done = true;
                }
                _ => {}
            }
            // The server may have closed already; the next read tells.
            let _ = self.s.write_all(&out);
        }
    }
}
