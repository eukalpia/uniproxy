//! A small FastCGI application, written after the specification and not with our own crate.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A request as the application got it.
#[derive(Clone, Debug, Default)]
pub struct Got {
    pub params: BTreeMap<String, String>,
    pub body: Vec<u8>,
    pub keep_conn: bool,
}

impl Got {
    /// A parameter; empty when there is none.
    pub fn get(&self, name: &str) -> &str {
        self.params.get(name).map_or("", String::as_str)
    }
}

pub struct App {
    pub addr: SocketAddr,
    pub got: Arc<Mutex<Vec<Got>>>,
    pub connections: Arc<AtomicUsize>,
}

impl App {
    pub fn last(&self) -> Got {
        self.got.lock().unwrap().last().cloned().expect("a request")
    }

    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

/// One record.
pub fn rec(kind: u8, content: &[u8]) -> Vec<u8> {
    let pad = (8 - content.len() % 8) % 8;
    let mut v = vec![1, kind, 0, 1, (content.len() >> 8) as u8, content.len() as u8, pad as u8, 0];
    v.extend_from_slice(content);
    v.resize(v.len() + pad, 0xAA);
    v
}

pub fn stdout(content: &[u8]) -> Vec<u8> {
    content.chunks(60_000).flat_map(|c| rec(6, c)).collect()
}

/// END_REQUEST with a protocol status.
pub fn end(status: u8) -> Vec<u8> {
    rec(3, &[0, 0, 0, 0, status, 0, 0, 0])
}

/// A whole answer: a CGI head and a body, and the end of the request.
pub fn answer(text: &str) -> Vec<u8> {
    [stdout(text.as_bytes()), end(0)].concat()
}

/// An application that answers each request with what `f` gives for it. The connection stays open
/// as long as the proxy wants it to, and `f` has given a whole answer.
pub fn app(f: impl Fn(&Got) -> Vec<u8> + Send + Sync + 'static) -> App {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let app = App { addr: l.local_addr().unwrap(), got: Arc::default(), connections: Arc::default() };
    let (got, connections, f) = (app.got.clone(), app.connections.clone(), Arc::new(f));
    std::thread::spawn(move || {
        while let Ok((s, _)) = l.accept() {
            connections.fetch_add(1, Ordering::SeqCst);
            let (got, f) = (got.clone(), f.clone());
            std::thread::spawn(move || serve(s, &got, &*f));
        }
    });
    app
}

fn serve(mut s: TcpStream, got: &Mutex<Vec<Got>>, f: &dyn Fn(&Got) -> Vec<u8>) {
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_nodelay(true).unwrap();
    while let Some(request) = request(&mut s) {
        got.lock().unwrap().push(request.clone());
        let bytes = f(&request);
        if s.write_all(&bytes).is_err() || !request.keep_conn || bytes.len() < 16 || bytes[bytes.len() - 15] != 3 {
            return;
        }
    }
}

/// The type and the content of the next record.
pub fn record(s: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut h = [0u8; 8];
    s.read_exact(&mut h).ok()?;
    assert_eq!((h[0], h[2], h[3]), (1, 0, 1), "version 1, request 1");
    let len = usize::from(h[4]) << 8 | usize::from(h[5]);
    let mut content = vec![0; len + usize::from(h[6])];
    s.read_exact(&mut content).ok()?;
    content.truncate(len);
    Some((h[1], content))
}

/// BEGIN_REQUEST and the parameters.
pub fn begin(s: &mut TcpStream) -> Option<Got> {
    let (kind, begin) = record(s)?;
    assert_eq!((kind, &begin[..2]), (1, &[0, 1][..]), "BEGIN_REQUEST of a responder");
    let mut params = Vec::new();
    loop {
        match record(s)? {
            (4, content) if content.is_empty() => break,
            (4, content) => params.extend(content),
            (kind, _) => panic!("record {kind} among the parameters"),
        }
    }
    Some(Got { params: pairs(&params), body: Vec::new(), keep_conn: begin[2] == 1 })
}

fn request(s: &mut TcpStream) -> Option<Got> {
    let mut got = begin(s)?;
    loop {
        match record(s)? {
            (5, content) if content.is_empty() => return Some(got),
            (5, content) => got.body.extend(content),
            (kind, _) => panic!("record {kind} in the body"),
        }
    }
}

fn pairs(mut b: &[u8]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let length = |b: &mut &[u8]| {
        let long = b[0] >> 7 == 1;
        let n = if long { u32::from_be_bytes([b[0] & 0x7f, b[1], b[2], b[3]]) } else { u32::from(b[0]) };
        *b = &b[if long { 4 } else { 1 }..];
        n as usize
    };
    while !b.is_empty() {
        let (n, v) = (length(&mut b), length(&mut b));
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        let before = out.insert(text(&b[..n]), text(&b[n..n + v]));
        assert!(before.is_none(), "{} is there twice", text(&b[..n]));
        b = &b[n + v..];
    }
    out
}
