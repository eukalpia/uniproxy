//! Requests as early data (`allow-0rtt`, RFC 8470), over real sockets. The client here withholds the end of its handshake
//! until it is told otherwise, so what a server has seen by then it has seen before the handshake was over.

use crate::support::*;

use std::cell::Cell;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream as StdStream};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use uniproxy_http::{HttpOptions, HttpService, TlsConfigs, Worker, serve_https};
use uniproxy_rt::{self as rt, LocalAccept, TcpListener};
use uniproxy_tls::{CertStore, ClientConfig, RootsChoice, TlsParams, client_config, server_config_params};

#[path = "../../uniproxy-quic/tests/relay.rs"]
mod relay;

const LIMIT: Duration = Duration::from_secs(10);

/// Serves `svc` over HTTPS, with early data.
fn front(svc: &Arc<HttpService>, protocol: &[u8]) -> SocketAddr {
    let ck = rcgen::generate_simple_self_signed(vec!["a.test".to_owned()]).unwrap();
    let store = CertStore::from_pem(ck.cert.pem().as_bytes(), ck.signing_key.serialize_pem().as_bytes()).unwrap();
    let tls = server_config_params(Arc::new(store), &[protocol], &TlsParams { early_data: true, ..TlsParams::default() }, None).unwrap();
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    rt::spawn(serve_https(LocalAccept::Own(l), Rc::new(Worker::new(svc.clone(), 0, None)), Arc::new(TlsConfigs::new(tls))));
    addr
}

/// A front with a session for its client.
struct Known {
    addr: SocketAddr,
    client: Arc<ClientConfig>,
}

async fn known(svc: &Arc<HttpService>, protocol: &[u8]) -> Known {
    let mut client = (*client_config(RootsChoice::DangerousInsecureSkipVerifyForTestBackends, &[protocol]).unwrap()).clone();
    client.enable_early_data = true;
    let known = Known { addr: front(svc, protocol), client: Arc::new(client) };
    // (The answer of this one does not matter. The session comes before it.)
    let mut first = known.dial();
    aside(move || {
        let _ = rustls::Stream::new(&mut first.conn, &mut first.tcp).write_all(b"GET /first HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n");
        let _ = rustls::Stream::new(&mut first.conn, &mut first.tcp).read(&mut [0; 1]);
    })
    .await;
    known
}

/// Runs what waits for a socket on a thread of its own.
async fn aside<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    let thread = std::thread::spawn(work);
    while !thread.is_finished() {
        rt::sleep(Duration::from_millis(1)).await;
    }
    thread.join().unwrap()
}

/// A socket that keeps what goes over it, and may hold it back.
struct Wire {
    tcp: StdStream,
    sent: Vec<u8>,
}

impl Read for Wire {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.tcp.read(buf)
    }
}

impl Write for Wire {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = self.tcp.write(data)?;
        self.sent.extend_from_slice(&data[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Peer {
    conn: rustls::ClientConnection,
    tcp: Wire,
}

impl Known {
    fn dial(&self) -> Peer {
        let tcp = StdStream::connect(self.addr).unwrap();
        tcp.set_read_timeout(Some(LIMIT)).unwrap();
        let conn = rustls::ClientConnection::new(self.client.clone(), ServerName::try_from("a.test").unwrap()).unwrap();
        Peer { conn, tcp: Wire { tcp, sent: Vec::new() } }
    }

    /// A client that has sent `request` with its first message, and nothing after it.
    fn begin(&self, request: &[u8]) -> Peer {
        let mut peer = self.dial();
        peer.conn.early_data().expect("the session allows early data").write_all(request).unwrap();
        while peer.conn.wants_write() {
            peer.conn.write_tls(&mut peer.tcp).unwrap();
        }
        peer
    }
}

impl Peer {
    /// Reads, and answers nothing, until `whole` says that this is all.
    async fn hear(mut self, whole: impl Fn(&[u8]) -> bool + Send + 'static) -> (Peer, Vec<u8>) {
        aside(move || {
            let mut got = Vec::new();
            while !whole(&got) {
                if self.conn.read_tls(&mut self.tcp).unwrap() == 0 {
                    break;
                }
                self.conn.process_new_packets().unwrap();
                let _ = self.conn.reader().read_to_end(&mut got);
            }
            (self, got)
        })
        .await
    }

    /// Ends the handshake and reads the answer to its end.
    async fn go_on(mut self, whole: impl Fn(&[u8]) -> bool + Send + 'static) -> Vec<u8> {
        aside(move || {
            let mut got = Vec::new();
            let mut stream = rustls::Stream::new(&mut self.conn, &mut self.tcp);
            let mut piece = [0; 4096];
            while !whole(&got) {
                match stream.read(&mut piece) {
                    Ok(n) if n > 0 => got.extend_from_slice(&piece[..n]),
                    _ => break,
                }
            }
            got
        })
        .await
    }
}

fn answered(got: &[u8]) -> bool {
    got.ends_with(b"ok")
}

fn get(path: &str, more: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n{more}\r\n").into_bytes()
}

/// What the server got for `path`.
fn seen(b: &Backend, path: &str) -> Vec<Seen> {
    b.seen.borrow().iter().filter(|s| s.head.split(' ').nth(1) == Some(path)).cloned().collect()
}

async fn until(what: &str, is_so: impl Fn() -> bool) {
    for _ in 0..5000 {
        if is_so() {
            return;
        }
        rt::sleep(Duration::from_millis(1)).await;
    }
    panic!("not in time: {what}");
}

#[test]
fn a_safe_request_goes_on_at_once_and_the_server_knows_that_it_is_early() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let k = known(&service(&format!("sites:\n{}", site("a.test", b.addr)), HttpOptions::default()), b"http/1.1").await;
        for more in ["", "Connection: close\r\n"] {
            let path = if more.is_empty() { "/kept" } else { "/closed" };
            let (peer, got) = k.begin(&get(path, more)).hear(answered).await;
            assert!(got.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&got));
            assert!(peer.conn.is_handshaking() || peer.conn.wants_write(), "the server has not heard the end of it");
            assert_eq!(seen(&b, path)[0].header("early-data").as_deref(), Some("1"));
            if more.is_empty() {
                // The next request on the connection is like any other.
                let mut peer = peer;
                peer.conn.writer().write_all(&get("/next", "")).unwrap();
                assert!(answered(&peer.go_on(answered).await));
                assert_eq!(seen(&b, "/next")[0].header("early-data"), None);
            } else {
                assert!(peer.go_on(|_| false).await.is_empty(), "the end comes after the answer, and nothing breaks");
            }
        }
    });
}

#[test]
fn a_request_that_does_something_waits_for_the_end_of_the_handshake() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let k = known(&service(&format!("sites:\n{}", site("a.test", b.addr)), HttpOptions::default()), b"http/1.1").await;
        for (path, request) in [
            ("/post", &b"POST /post HTTP/1.1\r\nHost: a.test\r\nContent-Length: 3\r\n\r\npay"[..]),
            ("/delete", b"DELETE /delete HTTP/1.1\r\nHost: a.test\r\n\r\n"),
            ("/body", b"GET /body HTTP/1.1\r\nHost: a.test\r\nContent-Length: 3\r\n\r\npay"),
        ] {
            let peer = k.begin(request);
            rt::sleep(Duration::from_millis(100)).await;
            assert!(seen(&b, path).is_empty(), "{path}: nobody knows yet whose request this is");
            let got = peer.go_on(answered).await;
            assert!(answered(&got), "{path}: {}", String::from_utf8_lossy(&got));
            let seen = seen(&b, path);
            assert_eq!((seen.len(), seen[0].header("early-data")), (1, None), "{path}");
        }
    });
}

/// RFC 8470, section 5.2: who has made a request early makes it again when the server says 425.
#[test]
fn a_server_that_says_too_early_gets_the_request_again_after_the_handshake() {
    rt::block_on(async {
        let early = Rc::new(Cell::new(0));
        let count = early.clone();
        let b = backend(move |s| match s.header("early-data") {
            Some(_) => {
                count.set(count.get() + 1);
                b"HTTP/1.1 425 Too Early\r\nContent-Length: 0\r\n\r\n".to_vec()
            }
            None => ok("ok"),
        });
        let k = known(&service(&format!("sites:\n{}", site("a.test", b.addr)), HttpOptions::default()), b"http/1.1").await;
        let peer = k.begin(&get("/early", ""));
        until("the server is asked", || early.get() == 1).await;
        rt::sleep(Duration::from_millis(50)).await;
        assert_eq!(seen(&b, "/early").len(), 1, "it is not asked again before that");
        let got = peer.go_on(answered).await;
        assert!(got.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&got));
        let asked: Vec<_> = seen(&b, "/early").iter().map(|s| s.header("early-data")).collect();
        assert_eq!(asked, [Some("1".to_owned()), None]);

        // A client that says by itself that its request may be a repetition is told what the server says of it.
        let (_, got) = k.begin(&get("/told", "Early-Data: 1\r\n")).hear(|got| got.ends_with(b"\r\n\r\n")).await;
        assert!(got.starts_with(b"HTTP/1.1 425"), "{}", String::from_utf8_lossy(&got));
        let heads = seen(&b, "/told");
        assert_eq!((heads.len(), heads[0].head.to_ascii_lowercase().matches("early-data").count()), (1, 1));
    });
}

/// `wait-for-handshake`, `ssl_fc_has_early`, `ssl_fc_early_rcvd`.
#[test]
fn rules_know_early_data_and_can_wait_for_the_handshake() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let rules = [
            "set-header X-Has %[ssl_fc_has_early]",
            "wait-for-handshake if { path_beg /careful }",
            "set-header X-Then %[ssl_fc_has_early]/%[ssl_fc_early_rcvd]",
        ];
        let yaml = format!("sites:\n  a.test:\n    to: [\"{}\"]\n    http_request:\n{}", b.addr, rules.map(|r| format!("      - \"{r}\"\n")).concat());
        let k = known(&service(&yaml, HttpOptions::default()), b"http/1.1").await;
        let of = |s: &Seen| (s.header("x-has").unwrap(), s.header("x-then").unwrap());
        assert_eq!(of(&seen(&b, "/first")[0]), ("0".into(), "0/0".into()), "no early data at all");

        k.begin(&get("/quick", "")).hear(answered).await;
        assert_eq!(of(&seen(&b, "/quick")[0]), ("1".into(), "1/1".into()));

        let peer = k.begin(&get("/careful", ""));
        rt::sleep(Duration::from_millis(100)).await;
        assert!(seen(&b, "/careful").is_empty());
        assert!(answered(&peer.go_on(answered).await));
        let got = &seen(&b, "/careful")[0];
        assert_eq!((of(got), got.header("early-data")), (("1".into(), "0/1".into()), None));
    });
}

/// A client whose handshake is not over holds up nobody who wants the same, and the cache asks for it like for any other.
#[test]
fn what_is_fetched_for_all_is_not_asked_for_as_early_data() {
    rt::block_on(async {
        for (cache, part) in [("coalesce: { wait: 8s }", ""), ("slice: 1m", "Range: bytes=0-1\r\n")] {
            let b = backend(|s| match s.header("early-data") {
                Some(_) => b"HTTP/1.1 425 Too Early\r\nCache-Control: max-age=60\r\nContent-Length: 0\r\n\r\n".to_vec(),
                None => b"HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 2\r\n\r\nok".to_vec(),
            });
            let yaml = format!("sites:\n{}    cache: {{ size: 64m, max_object: 8m, {cache} }}\n", site("a.test", b.addr));
            let k = known(&service(&yaml, HttpOptions::default()), b"http/1.1").await;
            let early = k.begin(&get("/all", part));
            rt::sleep(Duration::from_millis(100)).await;
            assert!(seen(&b, "/all").is_empty(), "{cache}: the server is not asked for somebody who may not be there");
            // Another one comes, and is through at once.
            let mut other = k.dial();
            other.conn.writer().write_all(&get("/all", part)).unwrap();
            let began = std::time::Instant::now();
            let got = other.go_on(answered).await;
            assert!(got.starts_with(b"HTTP/1.1 20") && answered(&got), "{cache}: {}", String::from_utf8_lossy(&got));
            assert!(began.elapsed() < Duration::from_secs(2), "{cache}: it has waited for the first one: {:?}", began.elapsed());
            let got = early.go_on(answered).await;
            assert!(got.starts_with(b"HTTP/1.1 20"), "{cache}: {}", String::from_utf8_lossy(&got));
            let marks: Vec<_> = seen(&b, "/all").iter().map(|s| s.header("early-data")).collect();
            assert!(marks.iter().all(Option::is_none), "{cache}: {marks:?}");
            // What is stored is there for early data as well, before the end of the handshake.
            let (_, got) = k.begin(&get("/all", part)).hear(answered).await;
            assert!(got.starts_with(b"HTTP/1.1 20"), "{cache}: {}", String::from_utf8_lossy(&got));
            assert_eq!(seen(&b, "/all").len(), marks.len(), "{cache}");
        }
    });
}

/// 425 says nothing of what was asked for, whatever a rule makes of it: the next one asks the server.
#[test]
fn a_server_that_says_too_early_is_not_quoted_to_others() {
    rt::block_on(async {
        let b = backend(|s| match s.header("early-data") {
            Some(_) => b"HTTP/1.1 425 Too Early\r\nCache-Control: max-age=60\r\nContent-Length: 2\r\n\r\nno".to_vec(),
            None => b"HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 2\r\n\r\nok".to_vec(),
        });
        for more in ["", ", coalesce: true"] {
            let rule = "http_response: [\"set-status 200 if { status 425 }\"]";
            let yaml = format!("sites:\n{}    cache: {{ size: 64m{more} }}\n    {rule}\n", site("a.test", b.addr));
            let p = crate::support::front(&service(&yaml, HttpOptions::default()), None);
            let ask = |fields: &str| {
                let request = get("/told", fields);
                client(move || one(p, &request).expect("an answer"))
            };
            let before = seen(&b, "/told").len();
            assert_eq!(ask("Early-Data: 1\r\n").await.body, b"no", "the client has said so itself");
            for _ in 0..2 {
                assert_eq!(ask("").await.body, b"ok");
            }
            assert!(seen(&b, "/told").len() >= before + 2, "the refusal is not kept");
        }
    });
}

/// The servers of `mirror` hear of a request when it is known to be none that was recorded.
#[test]
fn a_copy_goes_after_the_handshake_and_without_a_mark() {
    rt::block_on(async {
        let (b, copies) = (backend(|_| ok("ok")), backend(|_| ok("ok")));
        let yaml = format!(
            "limits: {{ handshake_timeout: 500ms }}\nsites:\n{}    mirror: {{ to: [\"{}\"] }}\n",
            site("a.test", b.addr),
            copies.addr
        );
        let svc = service(&yaml, HttpOptions::default());
        let k = known(&svc, b"http/1.1").await;
        let (peer, got) = k.begin(&get("/copied", "")).hear(answered).await;
        assert!(answered(&got) && seen(&b, "/copied")[0].header("early-data").is_some());
        rt::sleep(Duration::from_millis(50)).await;
        assert!(seen(&copies, "/copied").is_empty());
        let mut peer = peer;
        peer.conn.writer().write_all(&get("/next", "")).unwrap();
        assert!(answered(&peer.go_on(answered).await));
        until("the copy", || !seen(&copies, "/copied").is_empty()).await;
        let copy = &seen(&copies, "/copied")[0];
        assert_eq!((copy.header("early-data"), copy.header("x-mirrored").as_deref()), (None, Some("1")));

        // A handshake that never comes to its end leaves none.
        let dropped = || svc.mirrors()[0].1[2];
        let (peer, _) = k.begin(&get("/never", "")).hear(answered).await;
        until("the copy is given up", || dropped() == 1).await;
        assert!(seen(&copies, "/never").is_empty());
        drop(peer);
    });
}

/// Somebody has recorded what a client has sent, and sends it again, before the client is through and after it.
#[test]
fn a_recording_of_a_request_is_not_served() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let k = known(&service(&format!("sites:\n{}", site("a.test", b.addr)), HttpOptions::default()), b"http/1.1").await;
        let (peer, _) = k.begin(&get("/once", "")).hear(answered).await;
        let recording = peer.tcp.sent.clone();
        let addr = k.addr;
        let again = move |recording: Vec<u8>| {
            let mut thief = StdStream::connect(addr).unwrap();
            thief.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
            thief.write_all(&recording).unwrap();
            // (The server answers with a handshake that only the client could go on with.)
            while matches!(thief.read(&mut [0; 4096]), Ok(n) if n > 0) {}
        };
        let first = recording.clone();
        aside(move || again(first)).await;
        peer.go_on(|_| true).await;
        aside(move || again(recording)).await;
        assert_eq!(seen(&b, "/once").len(), 1);
    });
}

/// A client that never ends its handshake holds nobody up for longer than that may take.
#[test]
fn whoever_does_not_end_the_handshake_is_let_go() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let yaml = format!("limits: {{ handshake_timeout: 300ms }}\nsites:\n{}", site("a.test", b.addr));
        let k = known(&service(&yaml, HttpOptions::default()), b"http/1.1").await;
        let began = std::time::Instant::now();
        let (_, got) = k.begin(b"DELETE /never HTTP/1.1\r\nHost: a.test\r\n\r\n").hear(|_| false).await;
        assert!(got.is_empty() && seen(&b, "/never").is_empty());
        assert!(began.elapsed() < LIMIT / 2, "{:?}", began.elapsed());
    });
}

#[test]
fn over_http2_early_requests_go_on_and_the_others_wait() {
    use uniproxy_h2conn::{Connection, Event, Settings};
    rt::block_on(async {
        let b = backend(|s| if s.header("early-data").is_some() && s.head.contains("/late") { b"HTTP/1.1 425 Too Early\r\nContent-Length: 0\r\n\r\n".to_vec() } else { ok("ok") });
        let k = known(&service(&format!("sites:\n{}", site("a.test", b.addr)), HttpOptions::default()), b"h2").await;
        let mut h2 = Connection::client(Settings::client());
        let mut open = |method: &[u8], path: &[u8]| {
            h2.open(&[(b":method", method), (b":scheme", b"https"), (b":authority", b"a.test"), (b":path", path)], true).unwrap();
        };
        open(b"GET", b"/quick");
        open(b"DELETE", b"/delete");
        open(b"GET", b"/late");
        let peer = k.begin(h2.pending_output());
        until("two of them are at the server", || seen(&b, "/quick").len() + seen(&b, "/late").len() == 2).await;
        rt::sleep(Duration::from_millis(50)).await;
        assert!(seen(&b, "/delete").is_empty() && seen(&b, "/late").len() == 1);
        let bytes = h2.pending_output().len();
        h2.consume_output(bytes);
        let got = peer
            .go_on(move |got| {
                // (Three answers with a body each.)
                got.windows(2).filter(|w| w == b"ok").count() == 3
            })
            .await;
        h2.feed(&got, 0).unwrap();
        let mut good = 0;
        while let Some(event) = h2.poll_event() {
            if let Event::Response { headers, .. } = event {
                good += usize::from(headers.iter().any(|(n, v)| n == b":status" && v == b"200"));
            }
        }
        assert_eq!(good, 3);
        let marks = |path| seen(&b, path).iter().map(|s| s.header("early-data").is_some()).collect::<Vec<_>>();
        assert_eq!((marks("/quick"), marks("/delete"), marks("/late")), (vec![true], vec![false], vec![true, false]));
    });
}

/// Over HTTP/3 the same, as far as the client has shown that its address is its own.
#[test]
fn over_http3_early_requests_go_on_and_the_others_wait() {
    use std::sync::atomic::Ordering::Relaxed;
    use uniproxy_http::serve_http3;
    use uniproxy_io::sock::ListenOpts;
    use uniproxy_quic::{Dialer, Listener, Settings};
    rt::block_on(async {
        let b = backend(|s| if s.header("early-data").is_some() && s.head.contains("/late") { b"HTTP/1.1 425 Too Early\r\nContent-Length: 0\r\n\r\n".to_vec() } else { ok("ok") });
        let rule = "http_request: [\"set-header X-Has %[ssl_fc_has_early]\"]";
        let svc = service(&format!("sites:\n  a.test:\n    to: [\"{}\"]\n    {rule}\n", b.addr), HttpOptions::default());
        let ck = rcgen::generate_simple_self_signed(vec!["a.test".to_owned()]).unwrap();
        let store = CertStore::from_pem(ck.cert.pem().as_bytes(), ck.signing_key.serialize_pem().as_bytes()).unwrap();
        let tls = server_config_params(Arc::new(store), &[b"h3"], &TlsParams { early_data: true, ..TlsParams::default() }, None).unwrap();
        let settings = Settings { early_data: Some(Duration::from_secs(60)), ..Settings::default() };
        let listener = Listener::open(([127, 0, 0, 1], 0).into(), 1, &ListenOpts::default(), tls, settings).unwrap();
        let worker = Rc::new(Worker::new(svc, 0, None));
        rt::spawn(serve_http3(&listener, &rt::ThreadCtx { index: 0, threads: 1 }, worker).unwrap());
        let network = relay::relay(listener.local_addr());

        let mut client = (*client_config(RootsChoice::DangerousInsecureSkipVerifyForTestBackends, &[b"h3"]).unwrap()).clone();
        client.enable_early_data = true;
        let dialer = Dialer::new(false, Settings::default()).unwrap();
        let tls = dialer.tls(Arc::new(client)).unwrap();
        let first = h3c::Client::over(dialer.connect(network.addr, "a.test", &tls).await.unwrap());
        assert_eq!(first.read(first.send("GET", "a.test", "/first", &[], None)).await.status, 200);
        first.close();

        network.network.holds.store(true, Relaxed);
        let quic = dialer.connect_early(network.addr, "a.test", &tls).await.unwrap();
        assert!(quic.is_early());
        let client = h3c::Client::over(quic);
        let ids = [("GET", "/quick"), ("DELETE", "/delete"), ("GET", "/late")].map(|(method, path)| client.send(method, "a.test", path, &[], None));
        until("two of them are at the server", || seen(&b, "/quick").len() + seen(&b, "/late").len() == 2).await;
        rt::sleep(Duration::from_millis(50)).await;
        assert!(seen(&b, "/delete").is_empty() && seen(&b, "/late").len() == 1);
        network.network.holds.store(false, Relaxed);
        for id in ids {
            assert_eq!(client.read(id).await.status, 200);
        }
        let marks = |path| seen(&b, path).iter().map(|s| s.header("early-data").is_some()).collect::<Vec<_>>();
        assert_eq!((marks("/quick"), marks("/delete"), marks("/late")), (vec![true], vec![false], vec![true, false]));
        assert_eq!((seen(&b, "/first")[0].header("x-has").unwrap(), seen(&b, "/quick")[0].header("x-has").unwrap()), ("0".to_owned(), "1".to_owned()));
        // The next one is like any other.
        assert_eq!(client.read(client.send("GET", "a.test", "/next", &[], None)).await.status, 200);
        assert_eq!(marks("/next"), [false]);
    });
}

/// A server over TLS that takes early data, and says of each request whether it came as that: the head, and the mark.
struct TlsOrigin {
    addr: SocketAddr,
    seen: Rc<std::cell::RefCell<Vec<(String, bool)>>>,
}

fn tls_origin(answer: impl Fn(&str, bool) -> Vec<u8> + 'static) -> TlsOrigin {
    use uniproxy_tls::TlsStream;
    let ck = rcgen::generate_simple_self_signed(vec!["srv.test".to_owned()]).unwrap();
    let store = CertStore::from_pem(ck.cert.pem().as_bytes(), ck.signing_key.serialize_pem().as_bytes()).unwrap();
    let tls = server_config_params(Arc::new(store), &[b"http/1.1"], &TlsParams { early_data: true, ..TlsParams::default() }, None).unwrap();
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let origin = TlsOrigin { addr: l.local_addr().unwrap(), seen: Rc::default() };
    let (seen, answer) = (origin.seen.clone(), Rc::new(answer));
    rt::spawn(async move {
        while let Ok((tcp, _)) = l.accept().await {
            let (tls, seen, answer) = (tls.clone(), seen.clone(), answer.clone());
            rt::spawn(async move {
                let Ok(s) = TlsStream::accept_with(tcp, None, |_| tls, LIMIT).await else { return };
                let is_early = s.early_data().is_some();
                let (_, buf) = s.recv(rt::buf_pool().get()).await;
                let head = String::from_utf8_lossy(buf.as_slice()).into_owned();
                let bytes = answer(&head, is_early);
                seen.borrow_mut().push((head, is_early));
                let _ = s.send_all(uniproxy_buf::Buf::from_vec(bytes)).await;
                let _ = s.shutdown_write().await;
                let _ = s.recv(rt::buf_pool().get()).await;
            });
        }
    });
    origin
}

const CLOSE: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

/// `allow-0rtt` of a server with `retry-on 0rtt-rejected`: a safe request goes with the first message to a server that has
/// been here before, and one that the server does not want like that goes again as ever.
#[test]
fn a_safe_request_goes_to_the_server_with_the_first_message() {
    rt::block_on(async {
        let o = tls_origin(|head, is_early| match is_early && head.contains("/late") {
            true => b"HTTP/1.1 425 Too Early\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
            false => CLOSE.as_bytes().to_vec(),
        });
        let yaml = |early: bool, more: &str| format!("sites:\n  a.test:\n    to: [\"https://{}\"]\n    backend_tls: {{ verify: false, early_data: {early} }}\n{more}", o.addr);
        let retry = "    retry_on: [0rtt-rejected]\n";
        let ask = async |p: SocketAddr, method: &str, path: &str, body: &str| {
            let head = format!("{method} {path} HTTP/1.1\r\nHost: a.test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            let head = if body.is_empty() { head.replace("Content-Length: 0\r\n", "") } else { head };
            let got = aside(move || {
                let mut s = StdStream::connect(p).unwrap();
                s.set_read_timeout(Some(LIMIT)).unwrap();
                s.write_all(head.as_bytes()).unwrap();
                let mut got = String::new();
                let _ = s.read_to_string(&mut got);
                got
            })
            .await;
            assert!(got.starts_with("HTTP/1.1 200"), "{path}: {got}");
        };
        let of = |path: &str| o.seen.borrow().iter().filter(|(head, _)| head.split(' ').nth(1) == Some(path)).map(|(_, early)| *early).collect::<Vec<_>>();
        let p = crate::support::proxy(&yaml(true, retry), HttpOptions::default());
        ask(p, "GET", "/first", "").await;
        ask(p, "GET", "/second", "").await;
        ask(p, "POST", "/pay", "money").await;
        ask(p, "DELETE", "/delete", "").await;
        ask(p, "GET", "/late", "").await;
        assert_eq!((of("/first"), of("/second"), of("/pay"), of("/delete"), of("/late")), (vec![false], vec![true], vec![false], vec![false], vec![true, false]));
        // Nobody has asked for it.
        for (n, yaml) in [yaml(true, ""), yaml(false, retry)].into_iter().enumerate() {
            let p = crate::support::proxy(&yaml, HttpOptions::default());
            let path = format!("/plain{n}");
            for _ in 0..3 {
                ask(p, "GET", &path, "").await;
            }
            assert_eq!(of(&path), [false; 3]);
        }
    });
}

/// What the client has sent as early data goes on as early data, with the word that it is.
#[test]
fn an_early_request_goes_to_the_server_as_one() {
    rt::block_on(async {
        let o = tls_origin(|_, _| CLOSE.as_bytes().to_vec());
        let yaml = format!("sites:\n  a.test:\n    to: [\"https://{}\"]\n    backend_tls: {{ verify: false, early_data: true }}\n", o.addr);
        let k = known(&service(&yaml, HttpOptions::default()), b"http/1.1").await;
        let (peer, got) = k.begin(&get("/early", "")).hear(answered).await;
        assert!(got.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&got));
        let (head, is_early) = o.seen.borrow().iter().find(|(head, _)| head.contains("/early ")).cloned().unwrap();
        assert!(is_early);
        assert_eq!(head.to_ascii_lowercase().matches("early-data: 1").count(), 1, "{head}");
        drop(peer);
    });
}
