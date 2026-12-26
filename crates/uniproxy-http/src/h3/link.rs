//! One HTTP/3 connection of a client.
//!
//! One task takes what QUIC tells, gives what has come on the streams to the sans-IO
//! [`Connection`](uniproxy_h3::Connection) and hands out its events. The tasks of the requests
//! write into QUIC themselves and wake the first one, which sends the datagrams of all of them.
//!
//! Memory: a stream is read only while there is room in its inbox. The rest stays in the windows
//! of QUIC, which the client does not get back before we have read. What we send stays with the
//! one who has it until QUIC takes it, which is no more than the client and the network allow;
//! only heads wait here ([`Link::unsent`]), at most one for each stream the client has open.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;
use std::time::{Duration, Instant};

use uniproxy_h2::ByStream;
use uniproxy_h3::{Connection, ErrorCode, Event, Fields, Output};
use uniproxy_quic::{self as quic, Bytes, Read};
use uniproxy_rt::{self as rt, JoinHandle};

use uniproxy_core::sessions::OpenRequest;

use crate::mux::{Client, Cut, Held, Inbox, Request, Stream};

/// Bytes of a request that wait for whoever takes them. The rules may ask for half of it.
const ROOM: usize = 64 * 1024;
const _: () = assert!(uniproxy_rules::MOST_BODY <= ROOM / 2);
/// Bytes read at once from the streams that are not requests.
const CONTROL: usize = 4 * 1024;
/// How often the loop looks for events before what is written goes out, at most (see [`Link::gather`]).
const GATHER_TURNS: usize = 4;
/// Resumed streams handled per turn before giving other connections on the thread a chance.
const RESUME_BURST: usize = 16;

/// A stream while its request is being served.
#[derive(Default)]
struct Served {
    inbox: Inbox,
    task: Cell<Option<JoinHandle>>,
    /// It was not read to the end, because the inbox was full.
    held_back: Cell<bool>,
    /// It is already queued in `behind_others` waiting for connection-wide untaken room.
    behind: Cell<bool>,
    /// Bytes of a DATA frame whose header is on its way, and which are still to come.
    announced: Cell<usize>,
    /// When the request began, for `show quic`.
    opened: Option<Instant>,
}

/// What QUIC has not taken yet.
#[derive(Default)]
struct Unsent {
    pieces: VecDeque<Bytes>,
    /// The stream ends after them.
    end: bool,
}

pub(super) struct Link {
    client: Client,
    quic: Rc<quic::Connection>,
    http: RefCell<Connection>,
    streams: RefCell<ByStream<u64, Rc<Served>>>,
    unsent: RefCell<ByStream<u64, Unsent>>,
    /// Streams that were held back and have room again.
    resumed: RefCell<VecDeque<u64>>,
    /// Bytes of all requests that nobody has taken yet, and how many there may be.
    untaken: Rc<Cell<usize>>,
    most_untaken: usize,
    /// Streams that are held back because of what the others have there.
    behind_others: RefCell<Vec<u64>>,
    over: Cell<bool>,
    last_heard: Cell<Instant>,
    /// When the client was asked for a sign of life, and how often it is.
    pinged: Cell<Instant>,
    ping_every: Duration,
}

impl Link {
    pub fn new(client: Client, quic: Rc<quic::Connection>) -> Rc<Link> {
        let opts = &client.w.svc.opts.h3;
        let now = rt::now();
        Rc::new(Link {
            quic,
            http: RefCell::new(Connection::server(opts.http.clone())),
            streams: RefCell::default(),
            unsent: RefCell::default(),
            resumed: RefCell::default(),
            untaken: Rc::default(),
            most_untaken: opts.untaken,
            behind_others: RefCell::default(),
            over: Cell::new(false),
            last_heard: Cell::new(now),
            pinged: Cell::new(now),
            ping_every: opts.ping_every(),
            client,
        })
    }

    /// Serves the connection until it is over.
    pub async fn run(self: &Rc<Self>) {
        self.carry_out(); // our SETTINGS
        while self.take_events() && self.gather().await {
            for _ in 0..RESUME_BURST {
                let Some(id) = self.resumed.borrow_mut().pop_front() else { break };
                self.read(id);
            }
            if !self.resumed.borrow().is_empty() {
                rt::yield_now().await;
                continue;
            }
            self.quic.changed().await;
        }
        self.over.set(true);
        self.http.borrow_mut().on_connection_closed();
        let left: Vec<_> = self.streams.borrow_mut().drain().collect();
        for (_, served) in left {
            served.stop();
        }
    }

    /// Answers to requests that came together are ready at nearly the same time, and to send a datagram costs
    /// more than anything else that is done for a small one. So what is ready already is taken first, if other
    /// requests of the client are being served: that makes one datagram of several answers. False: the
    /// connection is over.
    async fn gather(self: &Rc<Self>) -> bool {
        for _ in 0..GATHER_TURNS {
            if self.streams.borrow().len() < 2 {
                break;
            }
            rt::after_events().await;
            if !self.quic.has_news() {
                break;
            }
            if !self.take_events() {
                return false;
            }
        }
        true
    }

    /// Does what the events of QUIC ask for. False: the connection is over.
    fn take_events(self: &Rc<Self>) -> bool {
        while let Some(event) = self.quic.event() {
            match event {
                quic::Event::Opened(id) => self.read_from(id, true),
                quic::Event::Readable(id) => self.read(id),
                quic::Event::Writable(id) => {
                    if self.send_rest(id)
                        && let Some(served) = self.served(id)
                    {
                        served.inbox.writable.notify();
                    }
                }
                quic::Event::Stopped { stream, code } => {
                    let now = self.now_ms();
                    let _ = self.http.borrow_mut().on_stop_sending(stream, ErrorCode(code), now);
                    self.settle();
                    // Also when the response is complete and only on its way.
                    self.unsent.borrow_mut().remove(&stream);
                    self.quic.reset(stream, code);
                }
                quic::Event::Delivered(_) | quic::Event::MayOpen => {}
                quic::Event::Lost(_) => return false,
            }
        }
        true
    }

    /// Lets those go on that waited for the others, if there is room for them.
    fn let_others_go_on(&self) {
        if !self.behind_others.borrow().is_empty() && self.untaken.get() < self.most_untaken {
            let waiting = self.behind_others.take();
            let streams = self.streams.borrow();
            let mut resumed = self.resumed.borrow_mut();
            for id in waiting {
                if let Some(served) = streams.get(&id) {
                    served.behind.set(false);
                    resumed.push_back(id);
                }
            }
            drop(resumed);
            drop(streams);
            self.quic.wake();
        }
    }

    fn now_ms(&self) -> u64 {
        rt::now().saturating_duration_since(self.client.w.svc.epoch).as_millis() as u64
    }

    fn served(&self, id: u64) -> Option<Rc<Served>> {
        self.streams.borrow().get(&id).cloned()
    }

    /// Reads what has come on a stream, as long as there is room for it.
    fn read(self: &Rc<Self>, id: u64) {
        self.read_from(id, false);
    }

    /// The same. `unheard`: the protocol knows nothing of the stream yet, and hears of it here even if nothing has
    /// come on it: it has to know those that are given up.
    fn read_from(self: &Rc<Self>, id: u64, mut unheard: bool) {
        self.last_heard.set(rt::now());
        let mut pieces = Vec::new();
        loop {
            let room = match self.served(id) {
                // A request that is not known yet, or whose task is done with it.
                None => CONTROL,
                Some(served) => {
                    let own = ROOM.saturating_sub(served.inbox.owed());
                    if own == 0 {
                        return served.held_back.set(true);
                    }
                    let room = own.min(self.most_untaken.saturating_sub(self.untaken.get()));
                    if room == 0 {
                        if !served.behind.replace(true) {
                            self.behind_others.borrow_mut().push(id);
                        }
                        return;
                    }
                    room
                }
            };
            let next = self.quic.read(id, room, &mut pieces);
            let end = next == Read::End;
            let mut coming = pieces.drain(..).peekable();
            if (end || unheard) && coming.peek().is_none() && !self.feed(id, Bytes::new(), end) {
                return;
            }
            unheard = false;
            while let Some(piece) = coming.next() {
                // Most heads come with the end of their request, and are told with it: a request
                // that may have a body goes to a server in another way.
                if !self.feed(id, piece, end && coming.peek().is_none()) {
                    return;
                }
            }
            match next {
                Read::More => {}
                Read::Reset(code) => {
                    let now = self.now_ms();
                    let _ = self.http.borrow_mut().on_reset(id, ErrorCode(code), now);
                    return self.settle();
                }
                Read::Nothing | Read::End | Read::Unknown => return,
            }
        }
    }

    /// Gives bytes of a stream to the protocol; `end`: they are the last ones. False: the
    /// connection has failed.
    fn feed(self: &Rc<Self>, id: u64, mut data: Bytes, end: bool) -> bool {
        loop {
            let now = self.now_ms();
            let fed = {
                let mut http = self.http.borrow_mut();
                http.forgive(self.client.forgives());
                http.recv(id, &mut data, end, now)
            };
            self.settle();
            if fed.is_err() {
                return false;
            }
            if data.is_empty() {
                return true;
            }
        }
    }

    /// Hands out the events of the protocol, and does what it asks for.
    fn settle(self: &Rc<Self>) {
        loop {
            let event = self.http.borrow_mut().poll_event();
            let Some(event) = event else { break };
            match event {
                Event::Request { stream, headers, end_stream } => self.start(stream, headers, end_stream),
                Event::Data { stream, data, end_stream } => {
                    if let Some(served) = self.served(stream) {
                        served.inbox.append(&data, end_stream);
                    }
                }
                Event::Trailers { stream, headers } => {
                    if let Some(served) = self.served(stream) {
                        served.inbox.close(headers);
                    }
                }
                Event::Reset { stream, code, by_peer } => {
                    let served = self.streams.borrow_mut().remove(&stream);
                    if let Some(served) = served {
                        if by_peer {
                            served.inbox.broken_off(code.0);
                        }
                        served.stop();
                        drop(served);
                        self.let_others_go_on();
                    }
                }
                // The first two are for clients. When the connection has failed, QUIC says so too.
                Event::Response { .. } | Event::Stopped { .. } | Event::GoAway { .. } | Event::ConnectionError { .. } => {}
            }
        }
        self.client.heard_glitches(self.http.borrow().glitches());
        self.carry_out();
    }

    /// Starts serving a request in a task of its own; a reset of the stream ends the task.
    fn start(self: &Rc<Self>, id: u64, headers: Fields, end: bool) {
        let Some(request) = Request::of(&self.client, id, &headers, end) else {
            Request::rejected(&self.client, id, &headers, true);
            let now = self.now_ms();
            self.http.borrow_mut().reject_stream(id, ErrorCode::H3_MESSAGE_ERROR, now);
            return;
        };
        let served = Rc::new(Served { opened: Some(rt::now()), inbox: Inbox::among(self.untaken.clone()), ..Served::default() });
        if end {
            served.inbox.end();
        }
        self.streams.borrow_mut().insert(id, served.clone());
        let (link, mine) = (self.clone(), served.clone());
        served.task.set(Some(rt::spawn(async move {
            request.serve(&link.client, Http3 { link: &link, id, served: &mine }).await;
            link.streams.borrow_mut().remove(&id);
            drop(mine);
            link.let_others_go_on();
        })));
    }

    /// Does what the protocol wants done on the transport.
    fn carry_out(&self) {
        loop {
            let output = self.http.borrow_mut().poll_output();
            let Some(output) = output else { break };
            match output {
                Output::Open { stream } => {
                    // A client must allow the three that we need (RFC 9114 6.2).
                    if self.quic.open(false) != Some(stream) {
                        self.quic.close(ErrorCode::H3_STREAM_CREATION_ERROR.0, "three streams are needed");
                    }
                    self.quic.prioritize(stream, 1);
                }
                Output::Data { stream, data, fin } => _ = self.put(stream, data, fin),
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

    /// Writes `data` on a stream, after what waits there. False: some of it has to wait.
    fn put(&self, id: u64, data: Bytes, end: bool) -> bool {
        {
            let mut unsent = self.unsent.borrow_mut();
            let waiting = unsent.entry(id).or_default();
            if !data.is_empty() {
                waiting.pieces.push_back(data);
            }
            waiting.end |= end;
        }
        self.send_rest(id)
    }

    /// Writes what waits on a stream. True: nothing does any more.
    fn send_rest(&self, id: u64) -> bool {
        let mut unsent = self.unsent.borrow_mut();
        let Some(Unsent { pieces, end }) = unsent.get_mut(&id) else { return true };
        // (A stream that takes nothing any more needs nothing: its end is told as an event.)
        if self.quic.write(id, pieces.make_contiguous()).is_ok() {
            pieces.retain(|piece| !piece.is_empty());
            if !pieces.is_empty() {
                return false;
            }
            if *end {
                let _ = self.quic.finish(id);
            }
        }
        unsent.remove(&id);
        true
    }
}

impl Served {
    /// Nobody waits for the response any more: the task ends wherever it is.
    fn stop(&self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// A stream of a client, for the task that serves its request.
#[derive(Clone, Copy)]
struct Http3<'a> {
    link: &'a Link,
    id: u64,
    served: &'a Served,
}

impl Stream for Http3<'_> {
    fn inbox(&self) -> &Inbox {
        &self.served.inbox
    }

    fn consumed(&self, n: usize) {
        let Served { inbox, held_back, .. } = self.served;
        inbox.repay(n);
        if held_back.get() && inbox.owed() <= ROOM / 2 {
            held_back.set(false);
            self.link.resumed.borrow_mut().push_back(self.id);
            self.link.quic.wake();
        }
        self.link.let_others_go_on();
    }

    fn send_fields(&self, fields: &[(&[u8], &[u8])], end: bool) -> Result<(), ()> {
        self.link.http.borrow_mut().send_headers(self.id, fields, end).map_err(drop)?;
        self.link.carry_out();
        Ok(())
    }

    /// Straight from `data` into QUIC, which copies no more than it takes.
    fn offer(&self, data: &[u8], end: bool) -> Option<usize> {
        let Http3 { link, id, served: Served { announced, .. } } = *self;
        let mut sent = 0;
        if !link.send_rest(id) {
            if data.is_empty() && end {
                // The end is not offered again: it waits behind what waits already.
                link.http.borrow_mut().send_data(id, &[], true).ok()?;
                link.carry_out();
            }
            return Some(0);
        }
        while sent < data.len() {
            let rest = &data[sent..];
            if announced.get() == 0 {
                let header = link.http.borrow_mut().announce_data(id, rest.len()).ok()?;
                announced.set(rest.len());
                if !link.put(id, header, false) {
                    break;
                }
            }
            let now = rest.len().min(announced.get());
            let n = link.quic.write_copy(id, &rest[..now]).ok()?;
            announced.set(announced.get() - n);
            sent += n;
            if n < now {
                break;
            }
        }
        if end && sent == data.len() {
            link.http.borrow_mut().send_data(id, &[], true).ok()?;
            link.carry_out();
        } else {
            link.quic.wake();
        }
        Some(sent)
    }

    fn reset(&self, why: Cut) -> bool {
        let code = match why {
            Cut::Refused => ErrorCode::H3_REQUEST_REJECTED,
            Cut::Cancelled => ErrorCode::H3_REQUEST_CANCELLED,
            Cut::Failed => ErrorCode::H3_INTERNAL_ERROR,
            Cut::NotNeeded => ErrorCode::H3_NO_ERROR,
        };
        let done = self.link.http.borrow_mut().send_reset(self.id, code).is_ok();
        self.link.carry_out();
        done
    }
}

impl Held for Link {
    fn client(&self) -> &Client {
        &self.client
    }

    fn is_over(&self) -> bool {
        self.over.get()
    }

    fn served(&self) -> usize {
        self.streams.borrow().len()
    }

    fn requests(&self) -> Vec<OpenRequest> {
        let now = rt::now();
        let mut found: Vec<OpenRequest> = self
            .streams
            .borrow()
            .iter()
            .map(|(&stream, served)| OpenRequest { stream, age: served.opened.map(|since| now.saturating_duration_since(since)) })
            .collect();
        found.sort_unstable_by_key(|r| r.stream);
        found
    }

    fn glitches(&self) -> u32 {
        self.http.borrow().glitches()
    }

    /// A connection on which nothing moves is over for QUIC, also when a server takes its time for
    /// an answer: then the client has to be heard of. Incomplete request heads time out at
    /// `head_timeout` even while other streams stay open.
    fn tick(&self) -> bool {
        let head_timeout = self.client.w.svc.opts.head_timeout.as_millis().min(u128::from(u64::MAX)) as u64;
        let sound = {
            let mut http = self.http.borrow_mut();
            // (The thread may have had less or more to do when the client was last heard of.)
            http.forgive(self.client.forgives());
            http.expire_incomplete_heads(head_timeout, self.now_ms()).is_ok()
        };
        self.client.heard_glitches(self.http.borrow().glitches());
        self.carry_out();
        if !sound {
            return false;
        }
        let now = rt::now();
        let quiet = now.saturating_duration_since(self.last_heard.get().max(self.pinged.get()));
        if !self.streams.borrow().is_empty() && quiet >= self.ping_every {
            self.pinged.set(now);
            self.quic.ping();
        }
        // (A request that was broken off has left its place without a word.)
        self.let_others_go_on();
        true
    }

    /// First that there will be no more, then, when the requests on their way have come, which one
    /// was the last (RFC 9114 5.2).
    fn go_away(&self) {
        {
            let mut http = self.http.borrow_mut();
            http.complete_shutdown(); // does nothing before the other
            http.begin_shutdown();
        }
        self.carry_out();
    }

    fn finish(&self) {
        {
            let mut http = self.http.borrow_mut();
            http.begin_shutdown();
            http.complete_shutdown();
            http.close(ErrorCode::H3_NO_ERROR, "");
        }
        self.carry_out();
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use rustls::pki_types::PrivatePkcs8KeyDer;
    use uniproxy_core::front_rules::Guest;
    use uniproxy_core::greeting::Ends;
    use uniproxy_core::sessions::Session;
    use uniproxy_io::sock::ListenOpts;
    use uniproxy_quic::{Dialer, Listener, Settings as QuicSettings, Verdict};
    use uniproxy_rt::ThreadCtx;

    use super::*;
    use crate::client_conn::ClientConn;
    use crate::{HttpOptions, HttpService, Worker};

    fn test_tls() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
        let made = rcgen::generate_simple_self_signed(["a.test".to_owned()]).unwrap();
        let cert = made.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key.into())
            .unwrap();
        server.alpn_protocols = vec![b"h3".to_vec()];
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let mut client = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![b"h3".to_vec()];
        (Arc::new(server), Arc::new(client))
    }

    fn test_client(peer: SocketAddr, local: SocketAddr) -> Client {
        test_client_with("", peer, local)
    }

    /// `limits`: of the configuration.
    fn test_client_with(limits: &str, peer: SocketAddr, local: SocketAddr) -> Client {
        let config = uniproxy_config::from_yaml(&format!("limits: {{ {limits} }}\nsites: {{ a.test: {{ to: [\"127.0.0.1:1\"] }} }}"), "test.yaml").unwrap();
        let address = |_: &uniproxy_config::model::Address| Ok(SocketAddr::from(([127, 0, 0, 1], 1)));
        let svc = Arc::new(HttpService::build(&config, HttpOptions::default(), address).unwrap());
        let worker = Rc::new(Worker::new(svc, 0, None));
        let guest = Guest::new(Ends { client: peer.into(), local: Some(local.into()) }, None);
        let conn = ClientConn::of(crate::FrontId::HTTPS, guest, rt::now(), Session::unlisted(peer.into()));
        Client::new(worker, conn)
    }

    #[test]
    fn repeated_reads_while_connection_window_is_full_do_not_grow_behind_others() {
        rt::block_on(async {
            let (server_tls, client_tls) = test_tls();
            let listener = Listener::open(([127, 0, 0, 1], 0).into(), 1, &ListenOpts::default(), server_tls, QuicSettings::default()).unwrap();
            let addr = listener.local_addr();
            let endpoint = listener.local(&ThreadCtx { index: 0, threads: 1 }, |_| Verdict::Accept).unwrap();
            let dialer = Dialer::new(false, QuicSettings::default()).unwrap();
            let tls = dialer.tls(client_tls).unwrap();
            let _client_quic = dialer.connect(addr, "a.test", &tls).await.unwrap();
            let server_quic = Rc::new(endpoint.accept().await.unwrap().unwrap());

            let link = Link::new(test_client(server_quic.peer_addr(), server_quic.local_addr()), server_quic);
            let served = Rc::new(Served { inbox: Inbox::among(link.untaken.clone()), ..Served::default() });
            link.streams.borrow_mut().insert(0, served);
            link.untaken.set(link.most_untaken);

            for _ in 0..1000 {
                link.read(0);
            }
            assert!(
                link.behind_others.borrow().len() <= 1,
                "behind_others grew to {} for one stalled stream",
                link.behind_others.borrow().len()
            );

            // Releasing room resumes the stream once and allows it to wait again later.
            link.untaken.set(0);
            link.let_others_go_on();
            assert!(link.behind_others.borrow().is_empty());
            assert_eq!(link.resumed.borrow().len(), 1);
            link.resumed.borrow_mut().clear();

            link.untaken.set(link.most_untaken);
            link.read(0);
            link.read(0);
            assert_eq!(link.behind_others.borrow().len(), 1);
        });
    }

    #[test]
    fn repeated_rejected_requests_count_glitches_and_close_connection() {
        rt::block_on(async {
            let (server_tls, client_tls) = test_tls();
            let listener = Listener::open(([127, 0, 0, 1], 0).into(), 1, &ListenOpts::default(), server_tls, QuicSettings::default()).unwrap();
            let addr = listener.local_addr();
            let endpoint = listener.local(&ThreadCtx { index: 0, threads: 1 }, |_| Verdict::Accept).unwrap();
            let dialer = Dialer::new(false, QuicSettings::default()).unwrap();
            let tls = dialer.tls(client_tls).unwrap();
            let _client_quic = dialer.connect(addr, "a.test", &tls).await.unwrap();
            let server_quic = Rc::new(endpoint.accept().await.unwrap().unwrap());

            let link = Link::new(test_client(server_quic.accepted_from(), server_quic.accepted_to()), server_quic);
            let mut client_h3 = Connection::client(uniproxy_h3::Settings {
                max_request_streams: 200,
                ..uniproxy_h3::Settings::client()
            });
            let mut sent = Vec::new();
            for _ in 0..101 {
                client_h3
                    .open(
                        &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.test")],
                        true,
                    )
                    .unwrap();
            }
            while let Some(out) = client_h3.poll_output() {
                if let Output::Data { stream, data, fin } = out {
                    sent.push((stream, data, fin));
                }
            }
            let mut bad = Fields::new();
            bad.push(b":method", b"GET");
            bad.push(b":path", b"/");
            bad.push(b":authority", b"bad host");
            for (stream, mut data, fin) in sent {
                if link.http.borrow().is_closed() {
                    break;
                }
                let now = link.now_ms();
                if link.http.borrow_mut().recv(stream, &mut data, fin, now).is_err() {
                    break;
                }
                loop {
                    let ev = link.http.borrow_mut().poll_event();
                    let Some(ev) = ev else { break };
                    if let Event::Request { stream, end_stream, .. } = ev {
                        link.start(stream, bad.clone(), end_stream);
                    }
                }
                link.carry_out();
            }
            assert!(link.glitches() >= 75, "expected glitches >= 75, got {}", link.glitches());
            assert!(link.http.borrow().is_closed(), "expected H3 connection to close after repeated bad requests");
        });
    }

    /// Whether it is forgiven that a head does not come to its end is seen when its time is up. (A thread of a test has
    /// nothing to do.)
    #[test]
    fn a_head_that_never_ends_is_forgiven_by_what_the_thread_has_to_do_then() {
        rt::block_on(async {
            let (server_tls, client_tls) = test_tls();
            let listener = Listener::open(([127, 0, 0, 1], 0).into(), 1, &ListenOpts::default(), server_tls, QuicSettings::default()).unwrap();
            let endpoint = listener.local(&ThreadCtx { index: 0, threads: 1 }, |_| Verdict::Accept).unwrap();
            let dialer = Dialer::new(false, QuicSettings::default()).unwrap();
            let tls = dialer.tls(client_tls).unwrap();
            for (cpu, goes_on) in [(50, true), (0, false)] {
                let _client_quic = dialer.connect(listener.local_addr(), "a.test", &tls).await.unwrap();
                let quic = Rc::new(endpoint.accept().await.unwrap().unwrap());
                let limits = format!("header_timeout: 1ms, glitches_cpu: {cpu}, http3: {{ glitches_threshold: 1 }}");
                let link = Link::new(test_client_with(&limits, quic.accepted_from(), quic.accepted_to()), quic);
                // The first byte of a frame, and nothing more. (The client was heard of at another time.)
                link.http.borrow_mut().forgive(!goes_on);
                link.http.borrow_mut().recv(0, &mut Bytes::from_static(&[1]), false, link.now_ms()).unwrap();
                rt::sleep(Duration::from_millis(5)).await;
                assert_eq!((link.tick(), link.glitches()), (goes_on, 1), "{cpu}");
            }
        });
    }
}
