//! An HTTP/2 server in the runtime, scripted by the test.

use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use uniproxy_buf::Buf;
use uniproxy_h2conn::{Connection, ErrorCode, Event, HeaderField, Settings};
use uniproxy_rt::{self as rt, AsyncStream, TcpListener};

/// A request as the server received it.
#[derive(Debug, Clone, Default)]
pub struct H2Seen {
    /// The connection it came on, from 0.
    pub conn: u32,
    pub stream: u32,
    pub headers: Fields,
    pub body: Vec<u8>,
    pub trailers: Fields,
    pub ended: bool,
    pub reset: Option<ErrorCode>,
}

impl H2Seen {
    pub fn header(&self, n: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str())
    }
}

/// One connection, as a script sees it.
pub struct H2Conn {
    /// From 0, in the order of the connections.
    pub number: u32,
    pub h2: Connection,
    /// Bytes to send as they are, after what the connection sends.
    pub raw: Vec<u8>,
    /// Response bytes that did not fit the client's window yet.
    waiting: Vec<(u32, Vec<u8>, Option<Fields>)>,
}

type Fields = Vec<(String, String)>;

impl H2Conn {
    /// Answers with a head only.
    pub fn head(&mut self, stream: u32, fields: &[(&str, &str)], end: bool) {
        let fields: Vec<(&[u8], &[u8])> = fields.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())).collect();
        self.h2.send_headers(stream, &fields, end).unwrap();
    }

    /// Sends body bytes, as the window allows, and then ends the stream: with `trailers`, or
    /// without any. `None` leaves it open.
    pub fn body(&mut self, stream: u32, data: &[u8], end: Option<&[(&str, &str)]>) {
        let end = end.map(|t| t.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect());
        self.waiting.push((stream, data.to_vec(), end));
        self.push();
    }

    /// Answers 200 with a body.
    pub fn answer(&mut self, stream: u32, body: &[u8]) {
        self.head(stream, &[(":status", "200")], false);
        self.body(stream, body, Some(&[]));
    }

    fn push(&mut self) {
        let h2 = &mut self.h2;
        self.waiting.retain_mut(|(id, data, end)| {
            let plain = matches!(end, Some(t) if t.is_empty());
            loop {
                let Ok(n) = h2.send_data(*id, data, plain) else { return false };
                data.drain(..n);
                if data.is_empty() {
                    break;
                }
                if n == 0 {
                    return true;
                }
            }
            if let Some(t) = end.as_ref().filter(|t| !t.is_empty()) {
                let fields: Vec<(&[u8], &[u8])> = t.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())).collect();
                let _ = h2.send_headers(*id, &fields, true);
            }
            false
        });
    }
}

pub struct H2Backend {
    pub addr: SocketAddr,
    pub seen: Rc<RefCell<Vec<H2Seen>>>,
    pub connections: Rc<Cell<u32>>,
}

impl H2Backend {
    /// Waits until `ready` says so.
    pub async fn until(&self, ready: impl Fn(&[H2Seen]) -> bool) {
        let t = std::time::Instant::now();
        while !ready(&self.seen.borrow()) {
            assert!(t.elapsed() < Duration::from_secs(5), "still {:?}", self.seen.borrow());
            rt::sleep(Duration::from_millis(2)).await;
        }
    }
}

fn strings(list: &[HeaderField]) -> Fields {
    list.iter().map(|(n, v)| (String::from_utf8_lossy(n).into_owned(), String::from_utf8_lossy(v).into_owned())).collect()
}

/// A server in the clear. `script` gets every event, and `None` every few milliseconds.
pub fn h2_backend(script: impl Fn(&mut H2Conn, Option<&Event>) + 'static) -> H2Backend {
    h2_backend_with(Settings::default(), script)
}

pub fn h2_backend_with(settings: Settings, script: impl Fn(&mut H2Conn, Option<&Event>) + 'static) -> H2Backend {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    let (seen, connections, script) = (Rc::new(RefCell::new(Vec::new())), Rc::new(Cell::new(0)), Rc::new(script));
    let (seen2, count) = (seen.clone(), connections.clone());
    rt::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let number = count.replace(count.get() + 1);
            let (seen, script, h2) = (seen2.clone(), script.clone(), Connection::server(settings.clone()));
            rt::spawn(async move { h2_serve_as(h2, &s, number, &seen, &*script).await });
        }
    });
    H2Backend { addr, seen, connections }
}

/// Serves one connection.
pub async fn h2_serve(
    s: &impl AsyncStream,
    number: u32,
    seen: &RefCell<Vec<H2Seen>>,
    script: &dyn Fn(&mut H2Conn, Option<&Event>),
) {
    h2_serve_as(Connection::server(Settings::default()), s, number, seen, script).await
}

async fn h2_serve_as(
    h2: Connection,
    s: &impl AsyncStream,
    number: u32,
    seen: &RefCell<Vec<H2Seen>>,
    script: &dyn Fn(&mut H2Conn, Option<&Event>),
) {
    let mut c = H2Conn { number, h2, raw: Vec::new(), waiting: Vec::new() };
    let mut buf = Vec::new();
    loop {
        let fed = c.h2.feed(&buf, 0);
        buf.drain(..*fed.as_ref().unwrap_or(&0));
        while let Some(ev) = c.h2.poll_event() {
            record(&ev, number, seen);
            if let Event::Data { stream, data, .. } = &ev {
                c.h2.consumed(*stream, data.len());
            }
            script(&mut c, Some(&ev));
        }
        script(&mut c, None);
        c.push();
        let mut out = c.h2.pending_output().to_vec();
        c.h2.consume_output(out.len());
        out.append(&mut c.raw);
        if !out.is_empty() && s.send_all(Buf::from_vec(out)).await.0.is_err() {
            return;
        }
        if fed.is_err() || c.h2.is_closed() {
            return;
        }
        if let Ok((r, b)) = rt::timeout(Duration::from_millis(3), s.recv(rt::buf_pool().get())).await {
            match r {
                Ok(n) if n > 0 => buf.extend_from_slice(b.as_slice()),
                _ => return,
            }
        }
    }
}

fn record(ev: &Event, conn: u32, seen: &RefCell<Vec<H2Seen>>) {
    let mut seen = seen.borrow_mut();
    if let Event::Request { stream, headers, end_stream } = ev {
        seen.push(H2Seen { conn, stream: *stream, headers: strings(headers), ended: *end_stream, ..H2Seen::default() });
        return;
    }
    let id = match ev {
        Event::Data { stream, .. } | Event::Trailers { stream, .. } | Event::Reset { stream, .. } => *stream,
        _ => return,
    };
    let Some(r) = seen.iter_mut().find(|r| r.conn == conn && r.stream == id) else { return };
    match ev {
        Event::Data { data, end_stream, .. } => {
            r.body.extend_from_slice(data);
            r.ended |= end_stream;
        }
        Event::Trailers { headers, .. } => {
            r.trailers = strings(headers);
            r.ended = true;
        }
        Event::Reset { code, .. } => r.reset = Some(*code),
        _ => {}
    }
}
