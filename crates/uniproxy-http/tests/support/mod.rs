#![allow(dead_code)]

pub mod collector;
pub mod fcgi;
pub mod h2c;
pub mod h2s;
pub mod front3;
pub mod h3c;
pub mod origin;

use std::cell::{Cell, RefCell};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream as StdStream};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use uniproxy_buf::Buf;
use uniproxy_config::model::Address;
use uniproxy_h1::{
    BodyKind, ChunkedDecoder, Header, Limits, Status, parse_request, parse_response, request_body,
};
use uniproxy_http::io::read_head;
use uniproxy_http::{HttpOptions, HttpService, Worker, serve_http};
use uniproxy_rt::{self as rt, LocalAccept, TcpListener, TcpStream};

/// A request as the backend received it.
#[derive(Debug, Clone)]
pub struct Seen {
    pub head: String,
    pub body: Vec<u8>,
}

impl Seen {
    pub fn header(&self, name: &str) -> Option<String> {
        self.head.lines().skip(1).find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
        })
    }
}

pub struct Backend {
    pub addr: SocketAddr,
    pub seen: Rc<RefCell<Vec<Seen>>>,
    pub connections: Rc<Cell<u32>>,
}

/// An HTTP/1.1 backend in the runtime: keep-alive, Content-Length and chunked request
/// bodies, answers each request with `respond(&seen)` (raw bytes).
pub fn backend(respond: impl Fn(&Seen) -> Vec<u8> + 'static) -> Backend {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Rc::new(RefCell::new(Vec::new()));
    let connections = Rc::new(Cell::new(0));
    let respond = Rc::new(respond);
    let (s2, c2) = (seen.clone(), connections.clone());
    rt::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            c2.set(c2.get() + 1);
            let (seen, respond) = (s2.clone(), respond.clone());
            rt::spawn(async move {
                let mut buf = Some(rt::buf_pool().get());
                loop {
                    let Ok(n) = read_head(&s, &mut buf, 64 * 1024, Duration::from_secs(10)).await
                    else {
                        return;
                    };
                    let data = buf.as_ref().unwrap().as_slice()[..n].to_vec();
                    buf.as_mut().unwrap().advance(n);
                    let mut hs = [Header::default(); 64];
                    let Ok(Status::Complete { value: req, .. }) =
                        parse_request(&data, &Limits { max_head_bytes: 65536, max_header_value_len: 65536, ..Limits::default() }, &mut hs)
                    else {
                        return;
                    };
                    let kind = request_body(&req).unwrap();
                    let body = read_body(&s, &mut buf, kind).await;
                    let rec = Seen {
                        head: String::from_utf8_lossy(&data).into_owned(),
                        body,
                    };
                    let out = respond(&rec);
                    seen.borrow_mut().push(rec);
                    if out.is_empty() {
                        return; // close without answering
                    }
                    let last = String::from_utf8_lossy(&out).to_ascii_lowercase().contains("\r\nconnection: close\r\n");
                    if s.send_all(Buf::from_vec(out)).await.0.is_err() || last {
                        return;
                    }
                }
            });
        }
    });
    Backend {
        addr,
        seen,
        connections,
    }
}

async fn read_body(s: &TcpStream, buf: &mut Option<Buf>, kind: BodyKind) -> Vec<u8> {
    let mut out = Vec::new();
    match kind {
        BodyKind::Length(n) => {
            while (out.len() as u64) < n {
                let b = buf.as_mut().unwrap();
                if b.is_empty() {
                    b.clear();
                    let (r, nb) = s.recv(buf.take().unwrap()).await;
                    *buf = Some(nb);
                    if !matches!(r, Ok(k) if k > 0) {
                        break;
                    }
                    continue;
                }
                let take = (b.len() as u64).min(n - out.len() as u64) as usize;
                out.extend_from_slice(&b.as_slice()[..take]);
                b.advance(take);
            }
        }
        BodyKind::Chunked => {
            let mut d = ChunkedDecoder::new(Limits::default());
            loop {
                let b = buf.as_mut().unwrap();
                if !b.is_empty() {
                    let r = d.decode(b.as_slice()).unwrap();
                    if let Some(range) = r.data.clone() {
                        out.extend_from_slice(&b.as_slice()[range]);
                    }
                    b.advance(r.consumed);
                    if r.done {
                        break;
                    }
                    if r.consumed > 0 {
                        continue;
                    }
                }
                let mut nb = buf.take().unwrap();
                nb.compact();
                let (r, nb) = s.recv(nb).await;
                *buf = Some(nb);
                if !matches!(r, Ok(k) if k > 0) {
                    break;
                }
            }
        }
        _ => {}
    }
    out
}

pub fn ok(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// The service that `yaml` describes.
pub fn service(yaml: &str, opts: HttpOptions) -> Arc<HttpService> {
    let cfg = uniproxy_config::from_yaml(yaml, "test.yaml").unwrap_or_else(|e| panic!("{e:?}"));
    let svc = HttpService::build(&cfg, opts, |a| match a {
        Address::Ip(sa) => Ok(*sa),
        other => Err(format!("{other:?}")),
    });
    Arc::new(svc.unwrap_or_else(|e| panic!("{e}")))
}

/// Serves `svc` on a fresh port of this thread.
pub fn front(svc: &Arc<HttpService>, log: Option<uniproxy_log::LogHandle>) -> SocketAddr {
    front_as(svc, 0, log)
}

/// The same as thread `index` of the proxy.
pub fn front_of(svc: &Arc<HttpService>, index: usize) -> SocketAddr {
    front_as(svc, index, None)
}

fn front_as(svc: &Arc<HttpService>, index: usize, log: Option<uniproxy_log::LogHandle>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    rt::spawn(serve_http(LocalAccept::Own(l), Rc::new(Worker::new(svc.clone(), index, log.map(|l| vec![l])))));
    addr
}

/// Runs the health checks of `svc`, as the binary does.
pub fn check_servers(svc: &HttpService) {
    for (pool, h) in svc.health_tasks() {
        rt::spawn(uniproxy_core::health::run_checks(pool, h));
    }
}

/// Starts the proxy for `yaml` on a fresh port.
pub fn proxy(yaml: &str, opts: HttpOptions) -> SocketAddr {
    front(&service(yaml, opts), None)
}

/// Starts the admin endpoint of `svc` on a fresh port. With `token` it takes changes.
pub fn admin_of(svc: &HttpService, token: Option<&str>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    let (tables, tables_epoch) = svc.stick_tables();
    let admin = uniproxy_admin::Admin {
        proxies: vec![svc.overview()],
        maker: None,
        tables,
        tables_epoch,
        peers: None,
        lists: svc.lists().clone(),
        certs: Arc::default(),
        resolvers: Vec::new(),
        acme: None,
        token: token.map(str::to_owned),
        names: Default::default(),
        threads: 1,
        global: svc.global(),
        hard_maxconn: svc.global().max_connections(),
        open_files: None,
        sockets: vec![uniproxy_admin::CliSocket { address: addr.to_string(), level: if token.is_some() { uniproxy_admin::Level::Admin } else { uniproxy_admin::Level::User } }],
        started: std::time::Instant::now(),
        released: String::new(),
        node: "uniproxy".to_string(),
        description: None,
        events: std::sync::Arc::new(uniproxy_admin::NoEvents),
        traces: None,
        mirrors: None,
        internal_ca: None,
        udp: None,
        vrrp: None,
    };
    rt::spawn(uniproxy_admin::serve(l, admin, |tcp| async move { Some(tcp) }));
    addr
}

pub fn site(host: &str, backend: SocketAddr) -> String {
    format!("  {host}:\n    to: [\"{backend}\"]\n")
}

/// Runs blocking client code on a std thread while the runtime keeps serving.
pub async fn client<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let out = Arc::new(Mutex::new(None));
    let o = out.clone();
    let h = std::thread::spawn(move || {
        let v = f();
        *o.lock().unwrap() = Some(v);
    });
    while !h.is_finished() {
        rt::sleep(Duration::from_millis(2)).await;
    }
    h.join().unwrap();
    out.lock().unwrap().take().unwrap()
}

#[derive(Debug, Clone)]
pub struct Resp {
    pub status: u16,
    pub head: String,
    pub body: Vec<u8>,
}

impl Resp {
    pub fn header(&self, name: &str) -> Option<String> {
        self.head.lines().skip(1).find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
        })
    }
}

pub fn connect(addr: SocketAddr) -> StdStream {
    let s = StdStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s
}

/// Reads one response from a blocking stream (keeps extra bytes in `pending`).
pub fn read_resp(s: &mut StdStream, pending: &mut Vec<u8>, head_request: bool) -> Option<Resp> {
    loop {
        if let Some(i) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
            let head_bytes = pending[..i + 4].to_vec();
            let mut hs = [Header::default(); 256];
            let Ok(Status::Complete { value: r, .. }) =
                parse_response(&head_bytes, &Limits { max_headers: 256, ..Limits::default() }, &mut hs)
            else {
                panic!(
                    "bad response head: {:?}",
                    String::from_utf8_lossy(&head_bytes)
                );
            };
            let status = r.status;
            let kind = if head_request {
                BodyKind::None
            } else {
                uniproxy_h1::response_body(&r, &uniproxy_h1::Method::Get).unwrap()
            };
            pending.drain(..i + 4);
            let body = match kind {
                BodyKind::None => Vec::new(),
                BodyKind::Length(n) => {
                    while (pending.len() as u64) < n {
                        fill(s, pending)?;
                    }
                    pending.drain(..n as usize).collect()
                }
                BodyKind::Chunked => {
                    let mut d = ChunkedDecoder::new(Limits::default());
                    let mut body = Vec::new();
                    loop {
                        let r = d.decode(pending).unwrap();
                        if let Some(range) = r.data.clone() {
                            body.extend_from_slice(&pending[range]);
                        }
                        pending.drain(..r.consumed);
                        if r.done {
                            break;
                        }
                        if r.consumed == 0 {
                            fill(s, pending)?;
                        }
                    }
                    body
                }
                BodyKind::UntilClose => {
                    while fill(s, pending).is_some() {}
                    std::mem::take(pending)
                }
            };
            return Some(Resp {
                status,
                head: String::from_utf8_lossy(&head_bytes).into_owned(),
                body,
            });
        }
        fill(s, pending)?;
    }
}

fn fill(s: &mut StdStream, pending: &mut Vec<u8>) -> Option<()> {
    let mut b = [0u8; 65536];
    match s.read(&mut b) {
        Ok(0) | Err(_) => None,
        Ok(n) => {
            pending.extend_from_slice(&b[..n]);
            Some(())
        }
    }
}

/// Sends `req` on a new connection and reads one response.
pub fn one(addr: SocketAddr, req: &[u8]) -> Option<Resp> {
    let mut s = connect(addr);
    s.write_all(req).unwrap();
    read_resp(&mut s, &mut Vec::new(), req.starts_with(b"HEAD "))
}

/// True if the server closes the connection (EOF, or a reset) within the read timeout.
pub fn closed(s: &mut StdStream) -> bool {
    let mut b = [0u8; 1];
    match s.read(&mut b) {
        Ok(n) => n == 0,
        Err(e) => !is_late(&e),
    }
}

/// True if a client that connects is turned away before it says a word. It may hear so before it is
/// told that it is connected.
pub fn turned_away(addr: SocketAddr) -> bool {
    match StdStream::connect(addr) {
        Ok(mut s) => {
            // macOS refuses it on a connection that is reset already, and there nothing waits.
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            closed(&mut s)
        }
        Err(e) => e.kind() == std::io::ErrorKind::ConnectionReset,
    }
}

/// The read timeout is over.
fn is_late(e: &std::io::Error) -> bool {
    matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
}

/// Waits until the access log at `path` has `n` lines: a request's line follows its response.
pub async fn logged(path: &std::path::Path, n: usize) {
    let t = std::time::Instant::now();
    while std::fs::read_to_string(path).map_or(0, |s| s.lines().count()) < n && t.elapsed() < Duration::from_secs(5) {
        rt::sleep(Duration::from_millis(5)).await;
    }
}

/// Like [`proxy`], and with the health checks of the configuration running.
pub fn proxy_with_checks(yaml: &str) -> SocketAddr {
    let svc = service(yaml, HttpOptions::default());
    check_servers(&svc);
    front(&svc, None)
}

pub fn get_host(p: SocketAddr, host: &str) -> Option<u16> {
    one(p, format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes()).map(|r| r.status)
}

/// Polls `a.test` until it answers `want` or time is up.
pub fn until_status(p: SocketAddr, host: &str, want: u16) -> bool {
    let end = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < end {
        if get_host(p, host) == Some(want) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

/// A blocking backend on its own thread: answers after `delay`, records peak concurrency.
pub fn counting_backend(delay: Duration) -> (std::net::SocketAddr, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    threaded_backend(delay, b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
}

/// A blocking backend on its own thread that has one answer for every request.
pub fn answering(answer: &[u8]) -> std::net::SocketAddr {
    threaded_backend(Duration::ZERO, answer).0
}

fn threaded_backend(delay: Duration, answer: &[u8]) -> (std::net::SocketAddr, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    let peak = std::sync::Arc::new(AtomicUsize::new(0));
    let live = std::sync::Arc::new(AtomicUsize::new(0));
    let (p, answer) = (peak.clone(), answer.to_vec());
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let (p, live, answer) = (p.clone(), live.clone(), answer.clone());
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    let now = live.fetch_add(1, Ordering::SeqCst) + 1;
                    p.fetch_max(now, Ordering::SeqCst);
                    std::thread::sleep(delay);
                    live.fetch_sub(1, Ordering::SeqCst);
                    if s.write_all(&answer).is_err() {
                        break;
                    }
                }
            });
        }
    });
    (a, peak)
}

/// The `n` log lines of `format` that `talk` leaves behind at a proxy with `rest` in its
/// configuration, sorted by the words that `format` begins with.
pub fn log_lines(format: &str, rest: &str, n: usize, talk: impl FnOnce(SocketAddr) + Send + 'static) -> Vec<String> {
    log_lines_of(format, rest, n, async move |svc, log| {
        let p = front(&svc, Some(log));
        client(move || talk(p)).await;
    })
}

/// The same with a listener and clients that `talk` makes on this thread.
pub fn log_lines_of(format: &str, rest: &str, n: usize, talk: impl AsyncFnOnce(Arc<HttpService>, uniproxy_log::LogHandle) + 'static) -> Vec<String> {
    let (format, rest) = (format.to_owned(), rest.to_owned());
    rt::block_on(async move { log_lines_with(&format, &rest, n, talk).await })
}

/// The same for a test that already runs, as its server does.
pub async fn log_lines_with(format: &str, rest: &str, n: usize, talk: impl AsyncFnOnce(Arc<HttpService>, uniproxy_log::LogHandle)) -> Vec<String> {
    use std::sync::atomic::{AtomicU32, Ordering};
    static FILES: AtomicU32 = AtomicU32::new(0);
    let name = format!("log-lines-{}-{}.log", std::process::id(), FILES.fetch_add(1, Ordering::Relaxed));
    let path = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let logger = uniproxy_log::Logger::try_start(uniproxy_log::Sink::File(path.clone()), uniproxy_log::LogOptions::default()).unwrap();
    let yaml = format!("log:\n  format: \"{format}\"\nsites:\n  a.test:\n{rest}");
    talk(service(&yaml, HttpOptions::default()), logger.handle()).await;
    logged(&path, n).await;
    let text = std::fs::read_to_string(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    let lines: Vec<String> = text.lines().map(str::to_owned).collect();
    assert_eq!(lines.len(), n, "{text}");
    lines
}
