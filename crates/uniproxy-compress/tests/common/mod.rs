#![allow(dead_code)]

use std::io::Read;

use uniproxy_compress::{Algo, Header, Policy, RequestHead, ResponseHead, negotiate};

/// A whole exchange described with string headers. Defaults to a request that compresses
/// under `Policy::default()` (gzip and br offered, a 4096-byte HTML 200 response).
#[derive(Clone)]
pub struct Exchange {
    pub req: Vec<(&'static str, &'static str)>,
    pub head: bool,
    pub req_http11: bool,
    pub status: u16,
    pub resp: Vec<(&'static str, &'static str)>,
    pub resp_http11: bool,
}

impl Exchange {
    pub fn ok() -> Self {
        Exchange {
            req: vec![("Accept-Encoding", "gzip, br")],
            head: false,
            req_http11: true,
            status: 200,
            resp: vec![("Content-Type", "text/html"), ("Content-Length", "4096")],
            resp_http11: true,
        }
    }

    pub fn accept_encoding(mut self, value: &'static str) -> Self {
        self.req = vec![("Accept-Encoding", value)];
        self
    }

    pub fn no_accept_encoding(mut self) -> Self {
        self.req.clear();
        self
    }

    pub fn user_agent(mut self, value: &'static str) -> Self {
        self.req.push(("User-Agent", value));
        self
    }

    pub fn add_resp(mut self, name: &'static str, value: &'static str) -> Self {
        self.resp.push((name, value));
        self
    }

    pub fn without_resp(mut self, name: &str) -> Self {
        self.resp.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
        self
    }

    pub fn replace_resp(self, name: &'static str, value: &'static str) -> Self {
        self.without_resp(name).add_resp(name, value)
    }

    pub fn run(&self, policy: &Policy) -> Option<Algo> {
        let req_headers: Vec<Header<'_>> = self
            .req
            .iter()
            .map(|(n, v)| Header::new(n.as_bytes(), v.as_bytes()))
            .collect();
        let resp_headers: Vec<Header<'_>> = self
            .resp
            .iter()
            .map(|(n, v)| Header::new(n.as_bytes(), v.as_bytes()))
            .collect();
        negotiate(
            policy,
            &RequestHead {
                head: self.head,
                http11: self.req_http11,
                headers: &req_headers,
            },
            &ResponseHead {
                status: self.status,
                http11: self.resp_http11,
                headers: &resp_headers,
            },
        )
    }
}

pub fn headers_of<'a>(pairs: &'a [(&'static str, &'static str)]) -> Vec<Header<'a>> {
    pairs
        .iter()
        .map(|(n, v)| Header::new(n.as_bytes(), v.as_bytes()))
        .collect()
}

/// Deterministic xorshift64*, so every test run sees the same bodies.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed.max(1))
    }
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n.max(1)
    }
}

/// JSON-like body of exactly `len` bytes: an array of records with repetitive keys and
/// pseudo-random values, so it compresses like real API responses.
pub fn json_body(len: usize, seed: u64) -> Vec<u8> {
    let mut rng = Rng::new(seed);
    let mut out = Vec::with_capacity(len + 256);
    out.push(b'[');
    let mut id = 0u64;
    while out.len() < len {
        if id > 0 {
            out.push(b',');
        }
        let record = format!(
            "{{\"id\":{},\"name\":\"user_{:08x}\",\"email\":\"u{}@example.test\",\"active\":{},\"score\":{}.{:03},\"tags\":[\"t{}\",\"t{}\"]}}",
            id,
            rng.next_u64() as u32,
            rng.below(10_000),
            rng.below(2) == 0,
            rng.below(1000),
            rng.below(1000),
            rng.below(16),
            rng.below(16),
        );
        out.extend_from_slice(record.as_bytes());
        id += 1;
    }
    out.truncate(len);
    out
}

/// Incompressible bytes of exactly `len` length.
pub fn random_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut rng = Rng::new(seed);
    (0..len).map(|_| rng.next_u64() as u8).collect()
}

pub fn decode(algo: Algo, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    match algo {
        Algo::Gzip => {
            flate2::read::GzDecoder::new(bytes)
                .read_to_end(&mut out)
                .expect("gzip decode");
        }
        Algo::Deflate => {
            flate2::read::ZlibDecoder::new(bytes)
                .read_to_end(&mut out)
                .expect("zlib decode");
        }
        Algo::Brotli => {
            brotli::Decompressor::new(bytes, 4096)
                .read_to_end(&mut out)
                .expect("brotli decode");
        }
    }
    out
}

/// Compresses `body` feeding `chunk`-byte pieces, then finishes. Returns the whole output.
pub fn compress_in_chunks(algo: Algo, level: u32, body: &[u8], chunk: usize) -> Vec<u8> {
    let mut enc = uniproxy_compress::Encoder::new(algo, level);
    let mut out = Vec::new();
    for piece in body.chunks(chunk.max(1)) {
        enc.encode(piece, &mut out).expect("encode");
    }
    enc.finish(&mut out).expect("finish");
    out
}

pub const ALL_ALGOS: [Algo; 3] = [Algo::Gzip, Algo::Deflate, Algo::Brotli];
