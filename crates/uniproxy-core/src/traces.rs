//! The spans of the process on their way to the collector (OTLP over HTTP): one thread with a
//! bounded queue.
//!
//! Whoever has a span only puts it into the queue. A collector that is slow, silent or gone costs
//! the spans that do not fit, which are counted and told of now and then, and nothing else.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::Path;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use uniproxy_buf::Buf;
use uniproxy_config::model::{TraceEndpoint, Tracing};
use uniproxy_h1::{Header, Limits, Status, Version, parse_response};
use uniproxy_rt::{self as rt, note};
use uniproxy_tls::{ClientConfig, RootsChoice, ServerName, TlsClientStream, client_config};
use uniproxy_trace::{Span, otlp};

/// A request holds no more spans than this.
const BATCH: usize = 512;
/// So many requests are on their way at a time: a collector that takes 10 ms for each one still
/// gets 200 000 spans a second.
const IN_FLIGHT: usize = 4;
/// A span waits this long at most for others to go with it.
const DELAY: Duration = Duration::from_secs(1);
/// Dropped spans are told of once in this time.
const TELL_EVERY: Duration = Duration::from_secs(30);
/// The most of an answer of the collector that is read.
const MOST_HEAD: usize = 16 * 1024;
const MOST_BODY: usize = 64 * 1024;

enum Msg {
    Span(Box<Span>),
    /// Send what is queued, and say when it is done.
    Flush(mpsc::Sender<()>),
    Stop,
    /// A request is over.
    Sent { spans: usize, outcome: Result<(), String> },
}

#[derive(Default)]
struct Counts {
    /// Spans in the queue or on their way.
    pending: AtomicUsize,
    sent: AtomicU64,
    dropped: AtomicU64,
}

/// The way to the collector. Dropping it sends what is queued and ends the thread.
pub struct Exporter {
    tx: rt::Sender<Msg>,
    counts: Arc<Counts>,
    most: usize,
}

impl std::fmt::Debug for Exporter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Exporter").field("sent", &self.sent()).field("dropped", &self.dropped()).finish()
    }
}

impl Exporter {
    /// Starts the thread. A relative `ca` is under `base_dir`.
    pub fn start(config: &Tracing, base_dir: Option<&Path>) -> Result<Exporter, String> {
        let tls = match config.endpoint.https {
            false => None,
            true => {
                let roots = match &config.ca {
                    None => RootsChoice::WebPki,
                    Some(file) => {
                        let path = base_dir.map_or_else(|| file.clone(), |dir| dir.join(file));
                        RootsChoice::CustomCaPem(std::fs::read(&path).map_err(|e| format!("tracing.ca: {}: {e}", path.display()))?)
                    }
                };
                let tls = client_config(roots, &[b"http/1.1"]).map_err(|e| format!("tracing: TLS: {e}"))?;
                let name = ServerName::try_from(config.endpoint.host.clone()).map_err(|e| format!("tracing.endpoint: {e}"))?;
                Some((tls, name))
            }
        };
        let mut resource = vec![("service.name".to_owned(), config.service.clone())];
        resource.extend(config.attributes.iter().cloned());
        let to = To {
            endpoint: config.endpoint.clone(),
            head: request_head(config),
            resource,
            tls,
            timeout: config.timeout,
        };
        let (tx, rx) = rt::channel();
        let counts = Arc::new(Counts::default());
        let exporter = Exporter { tx: tx.clone(), counts: counts.clone(), most: config.queue as usize };
        std::thread::Builder::new()
            .name("uniproxy-traces".into())
            .stack_size(1024 * 1024)
            .spawn(move || rt::block_on(run(to, rx, tx, counts)))
            .map_err(|e| format!("tracing: cannot start the thread: {e}"))?;
        Ok(exporter)
    }

    /// Queues a span. Never waits: a span that finds the queue full is dropped and counted.
    pub fn push(&self, span: Span) {
        if self.counts.pending.fetch_add(1, Relaxed) >= self.most {
            self.counts.pending.fetch_sub(1, Relaxed);
            self.counts.dropped.fetch_add(1, Relaxed);
            return;
        }
        self.tx.send(Msg::Span(Box::new(span)));
    }

    /// Sends what is queued and waits for it, `limit` at most. For the end of the process: it
    /// blocks the thread. `false`: the time was over.
    pub fn flush(&self, limit: Duration) -> bool {
        let (done, all_done) = mpsc::channel();
        self.tx.send(Msg::Flush(done));
        all_done.recv_timeout(limit).is_ok()
    }

    /// Spans that the collector has taken.
    pub fn sent(&self) -> u64 {
        self.counts.sent.load(Relaxed)
    }

    /// Spans that will never reach it.
    pub fn dropped(&self) -> u64 {
        self.counts.dropped.load(Relaxed)
    }
}

impl Drop for Exporter {
    fn drop(&mut self) {
        self.tx.send(Msg::Stop);
    }
}

/// Where and how the requests go.
struct To {
    endpoint: TraceEndpoint,
    /// The request head up to the value of `content-length`.
    head: Vec<u8>,
    resource: Vec<(String, String)>,
    tls: Option<(Arc<ClientConfig>, ServerName<'static>)>,
    timeout: Duration,
}

/// Connections that are kept for the next request.
type Kept = Rc<RefCell<Vec<Conn>>>;

fn request_head(config: &Tracing) -> Vec<u8> {
    let TraceEndpoint { https, host, port, path } = &config.endpoint;
    let host = if host.contains(':') { format!("[{host}]") } else { host.clone() };
    let port = if *port == if *https { 443 } else { 80 } { String::new() } else { format!(":{port}") };
    let mut head = format!("POST {path} HTTP/1.1\r\nhost: {host}{port}\r\ncontent-type: application/x-protobuf\r\n");
    if !config.headers.iter().any(|(n, _)| n == "user-agent") {
        head.push_str("user-agent: uniproxy\r\n");
    }
    for (name, value) in &config.headers {
        head.push_str(&format!("{name}: {}\r\n", value.0));
    }
    head.push_str("content-length: ");
    head.into_bytes()
}

async fn run(to: To, rx: rt::Receiver<Msg>, tx: rt::Sender<Msg>, counts: Arc<Counts>) {
    let (to, kept) = (Rc::new(to), Kept::default());
    let mut waiting: VecDeque<Span> = VecDeque::new();
    // When the first of those that wait has to go.
    let mut due = Instant::now();
    let (mut in_flight, mut stopping, mut flushes) = (0usize, false, Vec::<mpsc::Sender<()>>::new());
    let (mut why, mut told, mut told_at) = (String::new(), 0, None::<Instant>);
    loop {
        while in_flight < IN_FLIGHT && !waiting.is_empty() && (waiting.len() >= BATCH || stopping || !flushes.is_empty() || Instant::now() >= due) {
            let batch: Vec<Span> = waiting.drain(..waiting.len().min(BATCH)).collect();
            let (to, kept, tx) = (to.clone(), kept.clone(), tx.clone());
            in_flight += 1;
            rt::spawn(async move {
                let body = otlp::export_request(&to.resource, ("uniproxy", env!("CARGO_PKG_VERSION")), &batch);
                let outcome = match rt::timeout(to.timeout, post(&to, &kept, &body)).await {
                    Ok(outcome) => outcome.map_err(|e| e.to_string()),
                    Err(_) => Err(format!("no answer in {:?}", to.timeout)),
                };
                tx.send(Msg::Sent { spans: batch.len(), outcome });
            });
        }
        if waiting.is_empty() && in_flight == 0 {
            flushes.drain(..).for_each(|done| _ = done.send(()));
            if stopping {
                return;
            }
        }
        let dropped = counts.dropped.load(Relaxed);
        if dropped > told && told_at.is_none_or(|at| at.elapsed() >= TELL_EVERY) {
            let why = if why.is_empty() { "the queue was full" } else { why.as_str() };
            let TraceEndpoint { host, port, .. } = &to.endpoint;
            note!("tracing: {} span(s) dropped, collector {host}:{port}: {why}", dropped - told);
            (told, told_at) = (dropped, Some(Instant::now()));
        }
        let msg = if !waiting.is_empty() && in_flight < IN_FLIGHT {
            match rt::timeout(due.saturating_duration_since(Instant::now()), rx.recv()).await {
                Ok(msg) => msg,
                Err(_) => continue,
            }
        } else {
            rx.recv().await
        };
        match msg {
            None => return,
            Some(Msg::Span(span)) => {
                if waiting.is_empty() {
                    due = Instant::now() + DELAY;
                }
                waiting.push_back(*span);
            }
            Some(Msg::Flush(done)) => flushes.push(done),
            Some(Msg::Stop) => stopping = true,
            Some(Msg::Sent { spans, outcome }) => {
                in_flight -= 1;
                counts.pending.fetch_sub(spans, Relaxed);
                match outcome {
                    Ok(()) => {
                        counts.sent.fetch_add(spans as u64, Relaxed);
                        why.clear();
                    }
                    Err(e) => {
                        counts.dropped.fetch_add(spans as u64, Relaxed);
                        why = e;
                    }
                }
            }
        }
    }
}

enum Conn {
    Plain(rt::TcpStream),
    Tls(TlsClientStream),
}

impl Conn {
    async fn send_all(&self, buf: Buf) -> io::Result<()> {
        match self {
            Conn::Plain(c) => c.send_all(buf).await.0,
            Conn::Tls(c) => c.send_all(buf).await.0,
        }
    }

    /// Adds what comes next to `into`.
    async fn read(&self, into: &mut Vec<u8>) -> io::Result<()> {
        let buf = rt::buf_pool().get();
        let (n, buf) = match self {
            Conn::Plain(c) => c.recv(buf).await,
            Conn::Tls(c) => c.recv(buf).await,
        };
        if n? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        into.extend_from_slice(buf.as_slice());
        Ok(())
    }
}

async fn connect(to: &To) -> io::Result<Conn> {
    let TraceEndpoint { host, port, .. } = &to.endpoint;
    let addrs: Vec<SocketAddr> = match host.parse::<IpAddr>() {
        Ok(ip) => vec![SocketAddr::new(ip, *port)],
        Err(_) => {
            let target = (host.clone(), *port);
            let resolved = rt::aside(move || target.to_socket_addrs().map(|all| all.take(8).collect())).await;
            resolved.ok_or_else(|| io::Error::other("no resolver"))??
        }
    };
    let mut last = io::Error::new(io::ErrorKind::NotFound, "the name has no address");
    for addr in addrs {
        match rt::TcpStream::connect(addr).await {
            Ok(tcp) => {
                return Ok(match &to.tls {
                    None => Conn::Plain(tcp),
                    Some((config, name)) => Conn::Tls(TlsClientStream::connect(tcp, name.clone(), config.clone()).await?),
                });
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// One export, on a kept connection or a new one. A collector that does not say 2xx has not
/// taken the spans.
async fn post(to: &To, kept: &Kept, body: &[u8]) -> io::Result<()> {
    let mut request = Vec::with_capacity(to.head.len() + 16 + body.len());
    request.extend_from_slice(&to.head);
    request.extend_from_slice(format!("{}\r\n\r\n", body.len()).as_bytes());
    request.extend_from_slice(body);
    let old = kept.borrow_mut().pop();
    let (conn, answer) = match old {
        Some(conn) => match ask(&conn, &request).await {
            Ok(answer) => (conn, answer),
            // The collector may have closed it meanwhile: once more on a new one.
            Err(_) => {
                let conn = connect(to).await?;
                let answer = ask(&conn, &request).await?;
                (conn, answer)
            }
        },
        None => {
            let conn = connect(to).await?;
            let answer = ask(&conn, &request).await?;
            (conn, answer)
        }
    };
    if answer.reusable {
        kept.borrow_mut().push(conn);
    }
    match answer.status {
        200..=299 => Ok(()),
        status => Err(io::Error::other(format!("the collector answered {status}"))),
    }
}

struct Answer {
    status: u16,
    reusable: bool,
}

/// Sends `request` and reads the answer to it.
async fn ask(conn: &Conn, request: &[u8]) -> io::Result<Answer> {
    conn.send_all(Buf::from_vec(request.to_vec())).await?;
    let limits = Limits { max_head_bytes: MOST_HEAD, ..Limits::default() };
    let mut got = Vec::new();
    loop {
        conn.read(&mut got).await?;
        let mut fields = [Header::default(); 64];
        let (status, reusable, length, head_len) = match parse_response(&got, &limits, &mut fields) {
            Ok(Status::Partial) if got.len() < MOST_HEAD => continue,
            Ok(Status::Complete { value, head_len }) => {
                let field = |name: &str| value.headers.iter().find(|h| h.name.eq_ignore_ascii_case(name.as_bytes())).map(|h| h.value);
                let length = field("content-length").and_then(|v| std::str::from_utf8(v).ok()?.parse::<usize>().ok());
                let stays = value.version == Version::Http11 && !field("connection").is_some_and(|v| v.eq_ignore_ascii_case(b"close"));
                (value.status, stays, length, head_len)
            }
            _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "not an answer of HTTP")),
        };
        // The body says nothing that we need: it is read only for the sake of the next request.
        let Some(length) = length.filter(|&n| reusable && n <= MOST_BODY) else { return Ok(Answer { status, reusable: false }) };
        while got.len() < head_len + length {
            conn.read(&mut got).await?;
        }
        return Ok(Answer { status, reusable: got.len() == head_len + length });
    }
}
