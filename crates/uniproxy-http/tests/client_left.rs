//! Clients that leave before their answer has come. The server has to hear of it as it would
//! without a proxy between them: otherwise it works for nobody.

use crate::support;

use std::cell::Cell;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener as StdListener, TcpStream as StdStream};
use std::rc::Rc;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};

use support::h2s::h2_backend;
use support::*;
use uniproxy_buf::Buf;
use uniproxy_h2conn::{ErrorCode, Event};
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;
use uniproxy_tls::{RootsChoice, ServerName, TlsClientStream, client_config};

/// What a server has seen.
#[derive(Debug, PartialEq)]
enum Saw {
    /// A request, with its path.
    Request(String),
    /// The other side has stopped sending.
    End,
}

const SOON: Duration = Duration::from_secs(5);
/// Long enough to be sure that nothing comes.
const NEVER: Duration = Duration::from_millis(400);

/// A server that tells what it sees. It sends `first` when it has a request, and `then` when it
/// sees the end.
fn server(first: &'static [u8], then: &'static [u8]) -> (SocketAddr, Receiver<Saw>) {
    let l = StdListener::bind("127.0.0.1:0").unwrap();
    let (addr, (tell, told)) = (l.local_addr().unwrap(), channel());
    std::thread::spawn(move || {
        while let Ok((s, _)) = l.accept() {
            let tell = tell.clone();
            std::thread::spawn(move || watch(s, &tell, first, then));
        }
    });
    (addr, told)
}

fn watch(mut s: StdStream, tell: &Sender<Saw>, first: &[u8], then: &[u8]) {
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let (mut got, mut b) = (Vec::new(), [0; 65536]);
    loop {
        match s.read(&mut b) {
            Ok(n) if n > 0 => got.extend_from_slice(&b[..n]),
            _ => {
                let _ = s.write_all(then);
                let _ = tell.send(Saw::End);
                return;
            }
        }
        if got.windows(4).any(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&got).into_owned();
            got.clear();
            let _ = tell.send(Saw::Request(head.split(' ').nth(1).unwrap_or_default().to_owned()));
            s.write_all(first).unwrap();
        }
    }
}

fn request(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nhost: a.test\r\n\r\n")
}

fn asked(path: &str) -> Result<Saw, std::sync::mpsc::RecvTimeoutError> {
    Ok(Saw::Request(path.to_owned()))
}

/// Runs `talk` with the address of a proxy before such a server. `more` is of the site.
fn with(first: &'static [u8], then: &'static [u8], more: &str, talk: impl FnOnce(SocketAddr, Receiver<Saw>) + Send + 'static) {
    let more = more.to_owned();
    rt::block_on(async move {
        let (addr, told) = server(first, then);
        let p = proxy(&format!("sites:\n  a.test:\n    to: {{ addr: \"{addr}\", max_connections: 1 }}\n    health: off\n{more}"), HttpOptions::default());
        client(move || talk(p, told)).await;
    });
}

#[test]
fn the_server_hears_that_the_client_has_left() {
    with(b"", b"", "", |p, told| {
        let mut s = connect(p);
        s.write_all(request("/slow").as_bytes()).unwrap();
        assert_eq!(told.recv_timeout(SOON), asked("/slow"));
        assert!(told.recv_timeout(NEVER).is_err(), "the client is still there");
        drop(s);
        assert_eq!(told.recv_timeout(SOON), Ok(Saw::End));
    });
}

#[test]
fn also_after_an_upload() {
    with(b"", b"", "", |p, told| {
        let mut s = connect(p);
        // More than goes out with the head.
        s.write_all(b"POST /up HTTP/1.1\r\nhost: a.test\r\ncontent-length: 100000\r\n\r\n").unwrap();
        s.write_all(&[b'x'; 100_000]).unwrap();
        assert_eq!(told.recv_timeout(SOON), asked("/up"));
        assert!(told.recv_timeout(NEVER).is_err(), "the client is still there");
        drop(s);
        assert_eq!(told.recv_timeout(SOON), Ok(Saw::End));
    });
}

#[test]
fn also_while_an_answer_is_coming() {
    // Events, of which the next one may take hours.
    let events = b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\r\ndata: 1\n\n";
    with(events, b"", "", |p, told| {
        let mut s = connect(p);
        s.write_all(request("/events").as_bytes()).unwrap();
        let (mut got, mut b) = (Vec::new(), [0; 1000]);
        while !got.windows(7).any(|w| w == b"data: 1") {
            let n = s.read(&mut b).unwrap();
            assert!(n > 0);
            got.extend_from_slice(&b[..n]);
        }
        assert_eq!(told.recv_timeout(SOON), asked("/events"));
        drop(s);
        assert_eq!(told.recv_timeout(SOON), Ok(Saw::End));
    });
}

const LATE: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nlate";

/// The answer for a client that ends its side after its request, and goes on reading.
fn after_the_end(p: SocketAddr, told: &Receiver<Saw>) -> (u16, Vec<u8>) {
    let mut s = connect(p);
    s.write_all(request("/").as_bytes()).unwrap();
    assert_eq!(told.recv_timeout(SOON), asked("/"));
    s.shutdown(Shutdown::Write).unwrap();
    let r = read_resp(&mut s, &mut Vec::new(), false).expect("an answer");
    assert!(closed(&mut s));
    (r.status, r.body)
}

/// Nothing tells it from one that has gone: it is treated the same, but it can see that.
#[test]
fn a_client_that_only_stops_sending_is_told() {
    with(b"", LATE, "", |p, told| {
        assert_eq!(after_the_end(p, &told).0, 400);
        assert_eq!(told.recv_timeout(SOON), Ok(Saw::End));
    });
}

#[test]
fn a_request_in_the_queue_leaves_with_its_client() {
    with(b"", b"", "", |p, told| {
        let mut first = connect(p);
        first.write_all(request("/1").as_bytes()).unwrap();
        assert_eq!(told.recv_timeout(SOON), asked("/1"));
        // The server takes one at a time.
        let mut second = connect(p);
        second.write_all(request("/2").as_bytes()).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        drop(second);
        std::thread::sleep(Duration::from_millis(100));
        let mut third = connect(p);
        third.write_all(request("/3").as_bytes()).unwrap();
        assert!(told.recv_timeout(NEVER).is_err(), "the server has a request already");
        drop(first);
        assert_eq!(told.recv_timeout(SOON), Ok(Saw::End));
        assert_eq!(told.recv_timeout(SOON), asked("/3"));
        drop(third);
    });
}

#[test]
fn requests_that_wait_behind_another_are_no_end() {
    with(b"", b"", "", |p, told| {
        let mut s = connect(p);
        s.write_all((request("/1") + &request("/2")).as_bytes()).unwrap();
        assert_eq!(told.recv_timeout(SOON), asked("/1"));
        s.write_all(request("/3").repeat(2000).as_bytes()).unwrap();
        assert!(told.recv_timeout(NEVER).is_err(), "the client is still there");
    });
}

/// For old clients that end their side to say that the request is over.
#[test]
fn a_route_can_let_requests_outlive_their_clients() {
    let answers = b"HTTP/1.1 100 Continue\r\n\r\n";
    with(answers, b"", "    abort_on_close: false\n", |p, told| {
        let mut s = connect(p);
        s.write_all(request("/slow").as_bytes()).unwrap();
        assert_eq!(told.recv_timeout(SOON), asked("/slow"));
        s.shutdown(Shutdown::Write).unwrap();
        assert!(told.recv_timeout(NEVER).is_err(), "the server was told");
    });
    rt::block_on(async {
        let (slow, _) = counting_backend(NEVER);
        let p = proxy(&format!("sites:\n{}    abort_on_close: false\n", site("a.test", slow)), HttpOptions::default());
        let r = client(move || {
            let mut s = connect(p);
            s.write_all(request("/").as_bytes()).unwrap();
            s.shutdown(Shutdown::Write).unwrap();
            read_resp(&mut s, &mut Vec::new(), false).expect("an answer")
        });
        assert_eq!(r.await.status, 200);
    });
}

/// The termination states are those of HAProxy, and what a client got before it left counts.
#[test]
fn the_log_says_when_the_client_left() {
    const PIECE: &[u8] = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n3e8\r\n";
    let body: &'static [u8] = [PIECE, &[b'x'; 1000], b"\r\n"].concat().leak();
    let (silent, told) = server(b"", b"");
    let (talking, _more) = server(body, b"");
    let routes = format!(
        "    routes:\n      - {{ path: /talk, to: \"{talking}\", health: off }}\n      - {{ path: \"/*\", to: {{ addr: \"{silent}\", max_connections: 1 }}, health: off }}\n"
    );
    let mut seen = log_lines("%HP %ST %ts %B", &routes, 3, move |p| {
        let mut first = connect(p);
        first.write_all(request("/1").as_bytes()).unwrap();
        assert_eq!(told.recv_timeout(SOON), asked("/1"));
        let mut queued = connect(p);
        queued.write_all(request("/2").as_bytes()).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        drop(queued);
        std::thread::sleep(Duration::from_millis(100));
        drop(first);
        let mut third = connect(p);
        third.write_all(request("/talk").as_bytes()).unwrap();
        let (mut got, mut b) = (0, [0; 4096]);
        while got < 1000 {
            got += third.read(&mut b).unwrap();
        }
    });
    seen.sort();
    let bytes = |l: &str| l.rsplit(' ').next().unwrap().parse::<u64>().unwrap();
    assert!(seen[0].starts_with("/1 400 CH ") && seen[1].starts_with("/2 503 CQ "), "{seen:?}");
    assert!(seen[2].starts_with("/talk 200 CD ") && bytes(&seen[2]) > 1000, "{seen:?}");
}

#[test]
fn also_over_tls() {
    rt::block_on(async {
        let (addr, told) = server(b"", b"");
        let p = crate::https::https_proxy(&format!("sites:\n{}", site("a.test", addr)), &["a.test"]);
        let config = client_config(RootsChoice::DangerousInsecureSkipVerifyForTestBackends, &[b"http/1.1"]).unwrap();
        let tcp = rt::TcpStream::connect(p).await.unwrap();
        let c = TlsClientStream::connect(tcp, ServerName::try_from("a.test").unwrap(), config).await.unwrap();
        c.send_all(Buf::from_vec(request("/slow").into_bytes())).await.0.unwrap();
        let told = client(move || {
            assert_eq!(told.recv_timeout(SOON), asked("/slow"));
            assert!(told.recv_timeout(NEVER).is_err(), "the client is still there");
            told
        })
        .await;
        drop(c);
        assert_eq!(client(move || told.recv_timeout(SOON)).await, Ok(Saw::End));
    });
}

#[test]
fn an_http2_server_hears_it_for_the_stream() {
    rt::block_on(async {
        let resets = Rc::new(Cell::new(0));
        let counts = resets.clone();
        let b = h2_backend(move |_, ev| {
            if let Some(Event::Reset { code: ErrorCode::CANCEL, by_peer: true, .. }) = ev {
                counts.set(counts.get() + 1);
            }
        });
        let p = proxy(&format!("sites:\n  a.test:\n    to: \"h2c://{}\"\n", b.addr), HttpOptions::default());
        let mut s = connect(p);
        s.write_all(request("/slow").as_bytes()).unwrap();
        b.until(|seen| seen.len() == 1).await;
        assert_eq!(resets.get(), 0);
        drop(s);
        let since = Instant::now();
        while resets.get() == 0 {
            assert!(since.elapsed() < SOON, "the server was not told");
            rt::sleep(Duration::from_millis(5)).await;
        }
    });
}
