//! A client for HTTP/3 on the thread of the test. (The tests of the program use this file too.)

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use uniproxy_h3::{Connection, ErrorCode, Event, Output, Settings as Http};
use uniproxy_quic::{self as quic, Bytes, Dialer, Lost, Read, Settings};
use uniproxy_rt as rt;
use uniproxy_tls::{RootsChoice, client_config};

/// What has come on a stream.
#[derive(Debug, Clone, Default)]
pub struct Answer {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub trailers: Vec<(String, String)>,
    pub ended: bool,
    pub reset: Option<ErrorCode>,
    /// The server does not want the rest of the request.
    pub stopped: Option<ErrorCode>,
    /// The status of the first head on the stream, which is an interim one (1xx) if there was one.
    pub first_status: u16,
}

impl Answer {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
}

struct Inner {
    quic: quic::Connection,
    http: RefCell<Connection>,
    answers: RefCell<HashMap<u64, Answer>>,
    unsent: RefCell<HashMap<u64, (Vec<Bytes>, bool)>>,
    lost: RefCell<Option<Lost>>,
    goaway: Cell<Option<u64>>,
    /// Streams that the server does not let us open yet.
    unopened: RefCell<VecDeque<u64>>,
    /// Streams whose bytes are left where they are.
    unread: RefCell<Vec<u64>>,
}

pub struct Client(Rc<Inner>);

impl Client {
    /// Connects to `addr` as to `name`, whose certificate is not checked.
    pub async fn connect(addr: SocketAddr, name: &str) -> Client {
        Client::connect_with(addr, name, Settings::default()).await.unwrap()
    }

    pub async fn connect_with(addr: SocketAddr, name: &str, settings: Settings) -> std::io::Result<Client> {
        let tls = client_config(RootsChoice::DangerousInsecureSkipVerifyForTestBackends, &[b"h3"]).unwrap();
        let dialer = Dialer::new(false, settings).unwrap();
        Ok(Client::over(dialer.connect(addr, name, &dialer.tls(tls).unwrap()).await?))
    }

    /// Speaks HTTP/3 over a connection that is there already.
    pub fn over(quic: quic::Connection) -> Client {
        let inner = Rc::new(Inner {
            quic,
            http: RefCell::new(Connection::client(Http::client())),
            answers: RefCell::default(),
            unsent: RefCell::default(),
            lost: RefCell::default(),
            goaway: Cell::default(),
            unopened: RefCell::default(),
            unread: RefCell::default(),
        });
        rt::spawn(run(inner.clone()));
        Client(inner)
    }

    /// A whole request.
    pub fn send(&self, method: &str, host: &str, path: &str, extra: &[(&str, &str)], body: Option<&[u8]>) -> u64 {
        let id = self.head(method, host, path, extra, body.is_none());
        if let Some(b) = body {
            self.data(id, b, true);
        }
        id
    }

    pub fn head(&self, method: &str, host: &str, path: &str, extra: &[(&str, &str)], end: bool) -> u64 {
        let mut fields = vec![(":method", method), (":scheme", "https"), (":authority", host), (":path", path)];
        fields.splice(4..4, extra.iter().copied().filter(|(n, _)| n.starts_with(':')));
        fields.extend(extra.iter().copied().filter(|(n, _)| !n.starts_with(':')));
        let fields: Vec<_> = fields.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())).collect();
        let id = self.0.http.borrow_mut().open(&fields, end).unwrap();
        self.0.carry_out();
        id
    }

    pub fn data(&self, id: u64, mut data: &[u8], end: bool) {
        loop {
            // The machine takes no more than its output has room for, which goes into `unsent`.
            let n = self.0.http.borrow_mut().send_data(id, data, end).unwrap();
            self.0.carry_out();
            data = &data[n..];
            if data.is_empty() {
                return;
            }
        }
    }

    pub fn trailers(&self, id: u64, fields: &[(&str, &str)]) {
        let fields: Vec<_> = fields.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())).collect();
        self.0.http.borrow_mut().send_headers(id, &fields, true).unwrap();
        self.0.carry_out();
    }

    /// Begins a request, and leaves it at the first bytes of its head.
    pub fn part_of_a_head(&self) {
        let id = self.0.quic.open(true).unwrap();
        self.0.quic.write(id, &mut [Bytes::from_static(&[1, 0x40, 0x64, 0])]).unwrap(); // HEADERS, 100 bytes
    }

    /// Opens a stream on which nothing is sent yet, past the protocol. (Not for a client that also sends whole requests.)
    pub fn open_bare(&self) -> Option<u64> {
        self.0.quic.open(true)
    }

    /// Sends all that comes on such a stream.
    pub fn write_bare(&self, id: u64, data: &[u8]) {
        self.leave_unread(id);
        let _ = self.0.quic.write(id, &mut [Bytes::copy_from_slice(data)]);
        let _ = self.0.quic.finish(id);
        self.0.quic.wake();
    }

    /// Gives a stream up in both ways, past the protocol.
    pub fn give_up(&self, id: u64) {
        self.0.quic.reset(id, ErrorCode::H3_REQUEST_CANCELLED.0);
        self.stop(id);
    }

    /// Sends trailers (`x-a: 1`), and not the end of the stream after them.
    pub fn trailers_without_end(&self, id: u64) {
        self.0.quic.write(id, &mut [Bytes::from_static(b"\x01\x08\0\0\x23x-a\x011")]).unwrap();
        self.0.quic.wake();
    }

    /// Closes the connection, as a client that is done does.
    pub fn close(&self) {
        self.0.quic.close(ErrorCode::H3_NO_ERROR.0, "");
    }

    /// Gives a request up.
    pub fn cancel(&self, id: u64) {
        self.0.http.borrow_mut().send_reset(id, ErrorCode::H3_REQUEST_CANCELLED).unwrap();
        self.0.carry_out();
    }

    /// Does not want the answer, and says only that.
    pub fn stop(&self, id: u64) {
        self.0.quic.stop(id, ErrorCode::H3_REQUEST_CANCELLED.0);
        self.0.quic.wake();
    }

    /// Leaves what comes on a stream unread from now on.
    pub fn leave_unread(&self, id: u64) {
        self.0.unread.borrow_mut().push(id);
    }

    /// Reads such a stream after all.
    pub fn read_on(&self, id: u64) {
        self.0.unread.borrow_mut().retain(|other| *other != id);
        self.0.read(id);
    }

    /// Bytes of a stream that the server has not let us send yet.
    pub fn unsent(&self, id: u64) -> usize {
        self.0.unsent.borrow().get(&id).map_or(0, |(pieces, _)| pieces.iter().map(Bytes::len).sum())
    }

    pub fn answer(&self, id: u64) -> Answer {
        self.0.answers.borrow().get(&id).cloned().unwrap_or_default()
    }

    /// The whole answer, or what came before a reset or the end of the connection.
    pub async fn read(&self, id: u64) -> Answer {
        until("the answer", || {
            let answers = self.0.answers.borrow();
            answers.get(&id).is_some_and(|a| a.ended || a.reset.is_some()) || self.0.lost.borrow().is_some()
        })
        .await;
        self.answer(id)
    }

    /// The body, once it has `len` bytes.
    pub async fn read_part(&self, id: u64, len: usize) -> Vec<u8> {
        until("a part of the answer", || self.0.answers.borrow().get(&id).is_some_and(|a| a.body.len() >= len)).await;
        self.answer(id).body
    }

    /// How the connection has ended.
    pub async fn lost(&self) -> Lost {
        until("the end of the connection", || self.0.lost.borrow().is_some()).await;
        self.0.lost.borrow().clone().unwrap()
    }

    pub fn is_open(&self) -> bool {
        self.0.lost.borrow().is_none()
    }

    /// Whether the server has said that it takes WebSockets.
    pub fn takes_websocket(&self) -> bool {
        self.0.http.borrow().takes_connect_protocol() == Some(true)
    }

    /// The last GOAWAY of the server.
    pub fn goaway(&self) -> Option<u64> {
        self.0.goaway.get()
    }
}

/// Waits until `is_so`.
pub async fn until(what: &str, is_so: impl Fn() -> bool) {
    let since = rt::now();
    while !is_so() {
        assert!(rt::now() - since < Duration::from_secs(20), "{what} does not come");
        rt::sleep(Duration::from_millis(1)).await;
    }
}

async fn run(c: Rc<Inner>) {
    c.carry_out();
    loop {
        while let Some(event) = c.quic.event() {
            match event {
                quic::Event::Opened(id) | quic::Event::Readable(id) => c.read(id),
                quic::Event::Writable(id) => c.flush(id),
                quic::Event::Stopped { stream, code } => {
                    let _ = c.http.borrow_mut().on_stop_sending(stream, ErrorCode(code), 0);
                    c.unsent.borrow_mut().remove(&stream);
                    c.quic.reset(stream, code);
                    c.settle();
                }
                quic::Event::Lost(why) => {
                    c.lost.replace(Some(why));
                    return;
                }
                quic::Event::MayOpen => c.open_more(),
                quic::Event::Delivered(_) => {}
            }
        }
        c.quic.changed().await;
    }
}

fn text(fields: uniproxy_h3::Fields) -> Vec<(String, String)> {
    let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
    fields.iter().map(|(n, v)| (text(n), text(v))).collect()
}

impl Inner {
    fn read(&self, id: u64) {
        if self.unread.borrow().contains(&id) {
            return;
        }
        let mut pieces = Vec::new();
        let next = self.quic.read(id, usize::MAX, &mut pieces);
        if next == Read::End {
            pieces.push(Bytes::new());
        }
        let last = pieces.len().saturating_sub(1);
        for (i, mut piece) in pieces.into_iter().enumerate() {
            loop {
                self.http.borrow_mut().recv(id, &mut piece, next == Read::End && i == last, 0).unwrap();
                self.settle();
                if piece.is_empty() {
                    break;
                }
            }
        }
        if let Read::Reset(code) = next {
            let _ = self.http.borrow_mut().on_reset(id, ErrorCode(code), 0);
            self.settle();
        }
    }

    fn settle(&self) {
        let mut answers = self.answers.borrow_mut();
        while let Some(event) = self.http.borrow_mut().poll_event() {
            match event {
                Event::Response { stream, headers, end_stream } => {
                    let mut headers = text(headers);
                    let status = headers.remove(0).1.parse().unwrap();
                    let a = answers.entry(stream).or_default();
                    let first_status = if a.first_status != 0 { a.first_status } else { status };
                    *a = Answer { status, headers, ended: end_stream, first_status, stopped: a.stopped, ..Answer::default() };
                }
                Event::Data { stream, data, end_stream } => {
                    let a = answers.entry(stream).or_default();
                    a.body.extend_from_slice(&data);
                    a.ended |= end_stream;
                }
                Event::Trailers { stream, headers } => {
                    let a = answers.entry(stream).or_default();
                    (a.trailers, a.ended) = (text(headers), true);
                }
                Event::Reset { stream, code, .. } => answers.entry(stream).or_default().reset = Some(code),
                Event::Stopped { stream, code } => answers.entry(stream).or_default().stopped = Some(code),
                Event::GoAway { last_stream_id } => self.goaway.set(Some(last_stream_id)),
                Event::Request { .. } | Event::ConnectionError { .. } => panic!("{event:?}"),
            }
        }
        drop(answers);
        self.carry_out();
    }

    fn carry_out(&self) {
        while let Some(output) = self.http.borrow_mut().poll_output() {
            match output {
                Output::Open { stream } => {
                    self.unopened.borrow_mut().push_back(stream);
                    self.open_more();
                }
                Output::Data { stream, data, fin } => {
                    let mut unsent = self.unsent.borrow_mut();
                    let (pieces, end) = unsent.entry(stream).or_default();
                    pieces.push(data);
                    *end |= fin;
                    drop(unsent);
                    self.flush(stream);
                }
                Output::Reset { stream, code } => {
                    self.unsent.borrow_mut().remove(&stream);
                    self.quic.reset(stream, code.0);
                }
                Output::StopSending { stream, code } => self.quic.stop(stream, code.0),
                Output::Close { code, reason } => self.quic.close(code.0, reason),
            }
        }
        self.quic.wake();
    }

    fn open_more(&self) {
        loop {
            let next = self.unopened.borrow().front().copied();
            let Some(id) = next else { return };
            let Some(opened) = self.quic.open(id & 2 == 0) else { return };
            assert_eq!(opened, id);
            self.unopened.borrow_mut().pop_front();
            self.flush(id);
        }
    }

    fn flush(&self, id: u64) {
        if self.unopened.borrow().contains(&id) {
            return;
        }
        let mut unsent = self.unsent.borrow_mut();
        let Some((pieces, end)) = unsent.get_mut(&id) else { return };
        if self.quic.write(id, pieces).is_ok() {
            pieces.retain(|p| !p.is_empty());
            if !pieces.is_empty() {
                return;
            }
            if *end {
                let _ = self.quic.finish(id);
            }
        }
        unsent.remove(&id);
    }
}
