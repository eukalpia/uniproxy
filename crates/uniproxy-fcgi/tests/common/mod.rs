//! Helpers shared by the integration tests: reading back what the crate wrote.
#![allow(dead_code)]


use uniproxy_fcgi::{Application, Header, HttpVersion, Request, RequestId, write_params};

/// Name-value pairs, as read back.
pub type Pairs = Vec<(Vec<u8>, Vec<u8>)>;

/// One record read back from bytes: its type, request id and content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rec {
    pub kind: u8,
    pub id: u16,
    pub content: Vec<u8>,
}

/// Splits `bytes` into records, checking every header and padding. Panics if they do not add up.
pub fn records(mut bytes: &[u8]) -> Vec<Rec> {
    let mut out = Vec::new();
    while !bytes.is_empty() {
        assert!(bytes.len() >= 8, "short header");
        assert_eq!(bytes[0], 1, "version");
        let kind = bytes[1];
        let id = u16::from_be_bytes([bytes[2], bytes[3]]);
        let len = usize::from(u16::from_be_bytes([bytes[4], bytes[5]]));
        let pad = usize::from(bytes[6]);
        assert_eq!(bytes[7], 0, "reserved");
        assert!(bytes.len() >= 8 + len + pad, "record runs past the end");
        out.push(Rec { kind, id, content: bytes[8..8 + len].to_vec() });
        bytes = &bytes[8 + len + pad..];
    }
    out
}

/// The name-value pairs of the PARAMS records in `bytes`, up to and including the empty one.
pub fn params_of(bytes: &[u8]) -> Pairs {
    let mut stream = Vec::new();
    for r in records(bytes) {
        assert_eq!(r.kind, 4, "not a PARAMS record");
        if r.content.is_empty() {
            break;
        }
        stream.extend_from_slice(&r.content);
    }
    read_pairs(&stream)
}

/// Reads name-value pairs from a byte stream.
pub fn read_pairs(mut b: &[u8]) -> Pairs {
    let mut out = Vec::new();
    while !b.is_empty() {
        let (n, rest) = length(b);
        let (v, rest) = length(rest);
        assert!(rest.len() >= n + v, "pair runs past the end");
        out.push((rest[..n].to_vec(), rest[n..n + v].to_vec()));
        b = &rest[n + v..];
    }
    out
}

fn length(b: &[u8]) -> (usize, &[u8]) {
    if b[0] < 0x80 {
        (usize::from(b[0]), &b[1..])
    } else {
        let n = u32::from_be_bytes([b[0] & 0x7F, b[1], b[2], b[3]]);
        (n as usize, &b[4..])
    }
}

/// The value of a parameter, if present. Panics if it is there twice.
pub fn get<'p>(params: &'p [(Vec<u8>, Vec<u8>)], name: &str) -> Option<&'p [u8]> {
    let mut found = params.iter().filter(|(n, _)| n == name.as_bytes());
    let first = found.next().map(|(_, v)| v.as_slice());
    assert!(found.next().is_none(), "{name} is sent twice");
    first
}

pub fn id(n: u16) -> RequestId {
    RequestId::new(n).expect("non-zero")
}

/// A request with the usual fields. Tests change what they need.
pub struct Req {
    pub method: Vec<u8>,
    pub target: Vec<u8>,
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub tls: bool,
    pub content_length: u64,
    pub remote_user: Option<Vec<u8>>,
    pub path: Vec<u8>,
    pub split: Option<(std::ops::Range<usize>, Option<std::ops::Range<usize>>)>,
    pub extra: Vec<(Vec<u8>, Vec<u8>)>,
    pub pass: Vec<Vec<u8>>,
    pub docroot: Vec<u8>,
    pub index: Vec<u8>,
}

impl Req {
    pub fn get(target: &str) -> Self {
        let path = target.split('?').next().unwrap().as_bytes().to_vec();
        Req {
            method: b"GET".to_vec(),
            target: target.as_bytes().to_vec(),
            headers: vec![(b"Host".to_vec(), b"example.com".to_vec())],
            tls: false,
            content_length: 0,
            remote_user: None,
            path,
            split: None,
            extra: Vec::new(),
            pass: Vec::new(),
            docroot: b"/var/www/app".to_vec(),
            index: b"index.php".to_vec(),
        }
    }

    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.as_bytes().to_vec(), value.as_bytes().to_vec()));
        self
    }

    /// Writes the PARAMS of this request and reads them back.
    pub fn params(&self) -> Result<Pairs, uniproxy_fcgi::FcgiError> {
        let mut out = Vec::new();
        self.write_into(&mut out)?;
        Ok(params_of(&out))
    }

    pub fn write_into(&self, out: &mut Vec<u8>) -> Result<(), uniproxy_fcgi::FcgiError> {
        let headers: Vec<Header<'_>> = self.headers.iter().map(|(n, v)| Header { name: n, value: v }).collect();
        let extra: Vec<(&[u8], &[u8])> = self.extra.iter().map(|(n, v)| (n.as_slice(), v.as_slice())).collect();
        let pass: Vec<&[u8]> = self.pass.iter().map(|p| p.as_slice()).collect();
        let app = Application { docroot: &self.docroot, index: &self.index, pass_headers: &pass };
        let split = self.split.as_ref().map(|(s, i)| uniproxy_fcgi::PathSplit { script: s.clone(), info: i.clone() });
        let req = Request {
            method: &self.method,
            target: &self.target,
            version: HttpVersion::Http11,
            headers: &headers,
            client: "203.0.113.7:51234".parse().ok(),
            server: "192.0.2.1:443".parse().ok(),
            tls: self.tls,
            content_length: self.content_length,
            remote_user: self.remote_user.as_deref(),
            path: &self.path,
            split,
            extra: &extra,
        };
        write_params(out, id(1), &app, &req)
    }
}
