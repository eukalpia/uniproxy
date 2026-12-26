//! A collector of spans on a socket: it keeps what it gets, and can be bad in the ways that a
//! collector is.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use uniproxy_http::HttpService;
use uniproxy_rt as rt;

#[path = "../../../uniproxy-trace/tests/decoder/mod.rs"]
pub mod decoder;

pub use decoder::Got;

/// What it does with a request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Manner {
    Takes,
    /// Answers 500.
    Refuses,
    /// Reads and says nothing.
    Silent,
    /// Answers after a while.
    Slow,
}

#[derive(Default)]
pub struct Heard {
    pub spans: Vec<Got>,
    /// The heads of the requests.
    pub heads: Vec<String>,
    /// All that came, byte for byte.
    pub bytes: Vec<u8>,
}

#[derive(Clone)]
pub struct Collector {
    pub addr: SocketAddr,
    pub heard: Arc<Mutex<Heard>>,
    pub connections: Arc<AtomicUsize>,
}

impl Collector {
    pub fn start(manner: Manner) -> Collector {
        Collector::over(manner, |s| Box::new(s))
    }

    /// `wrap` makes of an accepted connection what is read and written (TLS).
    pub fn over(manner: Manner, wrap: impl Fn(std::net::TcpStream) -> Box<dyn Duplex> + Send + Sync + 'static) -> Collector {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let c = Collector { addr: l.local_addr().unwrap(), heard: Arc::default(), connections: Arc::default() };
        let (heard, connections, wrap) = (c.heard.clone(), c.connections.clone(), Arc::new(wrap));
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                connections.fetch_add(1, Ordering::SeqCst);
                let (heard, wrap) = (heard.clone(), wrap.clone());
                std::thread::spawn(move || serve(wrap(s), manner, &heard));
            }
        });
        c
    }

    /// `tracing:` for this collector, with `more` lines in the block.
    pub fn yaml(&self, more: &str) -> String {
        format!("tracing:\n  endpoint: http://{}/v1/traces\n{more}", self.addr)
    }

    pub fn spans(&self) -> Vec<Got> {
        self.heard.lock().unwrap().spans.clone()
    }

    /// The spans, once there are `n` of them.
    pub async fn wait(&self, svc: &HttpService, n: usize) -> Vec<Got> {
        let began = Instant::now();
        while self.heard.lock().unwrap().spans.len() < n && began.elapsed() < Duration::from_secs(10) {
            rt::sleep(Duration::from_millis(5)).await;
            svc.flush_traces(Duration::from_secs(2));
        }
        let spans = self.spans();
        assert!(spans.len() >= n, "{} spans of {n}: {spans:?}", spans.len());
        spans
    }
}

pub trait Duplex: Read + Write + Send {}
impl<T: Read + Write + Send> Duplex for T {}

fn serve(mut s: Box<dyn Duplex>, manner: Manner, heard: &Mutex<Heard>) {
    let mut got = Vec::new();
    let mut piece = [0u8; 65536];
    loop {
        let whole = got.windows(4).position(|w| w == b"\r\n\r\n").and_then(|at| {
            let head = String::from_utf8_lossy(&got[..at + 4]).into_owned();
            let length: usize = head.lines().find_map(|l| l.strip_prefix("content-length: "))?.parse().ok()?;
            (got.len() >= at + 4 + length).then_some((head, at + 4, length))
        });
        let Some((head, at, length)) = whole else {
            match s.read(&mut piece) {
                Ok(0) | Err(_) => return,
                Ok(n) => got.extend_from_slice(&piece[..n]),
            }
            continue;
        };
        {
            let mut heard = heard.lock().unwrap();
            heard.bytes.extend_from_slice(&got[..at + length]);
            heard.heads.push(head);
            if manner == Manner::Takes || manner == Manner::Slow {
                heard.spans.extend(decoder::decode(&got[at..at + length]));
            }
        }
        got.drain(..at + length);
        let answer: &[u8] = match manner {
            Manner::Takes => b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n",
            Manner::Refuses => b"HTTP/1.1 500 Internal Server Error\r\ncontent-length: 4\r\n\r\noops",
            Manner::Slow => {
                std::thread::sleep(Duration::from_millis(300));
                b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n"
            }
            Manner::Silent => continue,
        };
        if s.write_all(answer).and_then(|()| s.flush()).is_err() {
            return;
        }
    }
}
