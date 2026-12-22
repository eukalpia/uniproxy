//! A blocking HTTP/2 client (h2c prior knowledge) for tests.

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

/// A tiny blocking HTTP/2 client: one connection, several requests (one per stream).
pub struct Client {
    pub s: StdStream,
    enc: Encoder,
    dec: Decoder,
    pending: Vec<u8>,
    next: u32,
}

impl Client {
    pub fn connect(addr: SocketAddr) -> Client {
        let mut s = StdStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        encode_settings(&mut out, &[]).unwrap();
        s.write_all(&out).unwrap();
        Client { s, enc: Encoder::new(4096), dec: Decoder::new(4096), pending: Vec::new(), next: 1 }
    }

    pub fn send(&mut self, method: &str, authority: &str, path: &str, extra: &[(&str, &str)], body: Option<&[u8]>) -> u32 {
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
        encode_headers(&mut out, sid, body.is_none(), true, None, &block).unwrap();
        if let Some(b) = body {
            for chunk in b.chunks(16_000) {
                encode_data(&mut out, sid, false, chunk).unwrap();
            }
            encode_data(&mut out, sid, true, &[]).unwrap();
        }
        self.s.write_all(&out).unwrap();
        sid
    }

    /// Reads frames until stream `sid` ends; answers SETTINGS/PING and grants window.
    pub fn read(&mut self, sid: u32) -> H2Resp {
        let mut r = H2Resp::default();
        loop {
            while let Some((_, used)) = decode_frame(&self.pending, 1 << 24).unwrap() {
                // Re-decode from an owned copy so `pending` can be drained.
                let owned = self.pending[..used].to_vec();
                self.pending.drain(..used);
                let (f, _) = decode_frame(&owned, 1 << 24).unwrap().unwrap();
                match f {
                    Frame::Settings { ack: false, .. } => {
                        let mut out = Vec::new();
                        encode_settings_ack(&mut out).unwrap();
                        self.s.write_all(&out).unwrap();
                    }
                    Frame::Headers { stream_id, end_stream, block, .. } if stream_id == sid => {
                        let mut hs = Vec::new();
                        self.dec
                            .decode(block, &DecodeLimits::default(), &mut |n: &[u8], v: &[u8], _| {
                                hs.push((String::from_utf8_lossy(n).into_owned(), String::from_utf8_lossy(v).into_owned()))
                            })
                            .unwrap();
                        if r.status == 0 {
                            r.status = hs.iter().find(|(n, _)| n == ":status").unwrap().1.parse().unwrap();
                            r.headers = hs;
                        }
                        if end_stream {
                            return r;
                        }
                    }
                    Frame::Data { stream_id, end_stream, data, flow_len } if stream_id == sid => {
                        r.body.extend_from_slice(data);
                        if flow_len > 0 {
                            let mut out = Vec::new();
                            frame::encode_window_update(&mut out, 0, flow_len).unwrap();
                            frame::encode_window_update(&mut out, sid, flow_len).unwrap();
                            self.s.write_all(&out).unwrap();
                        }
                        if end_stream {
                            return r;
                        }
                    }
                    Frame::RstStream { stream_id, .. } if stream_id == sid => {
                        r.reset = true;
                        return r;
                    }
                    _ => {}
                }
            }
            let mut b = [0u8; 65536];
            let n = self.s.read(&mut b).expect("read");
            assert!(n > 0, "connection closed while waiting for stream {sid}");
            self.pending.extend_from_slice(&b[..n]);
        }
    }
}
