//! `Expect: 100-continue`: who waits for the word that the body may come, and who says it.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use uniproxy_http::HttpOptions;
use uniproxy_quic::Settings;
use uniproxy_rt as rt;

use crate::support::front3::front3;
use crate::support::*;

/// What a server does with the head of an upload.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Server {
    /// Says 100 after so many milliseconds.
    Continues(u64),
    /// Waits for the body and says nothing.
    Silent,
    /// Answers without the body, after so many milliseconds.
    Refuses(u64),
}

fn server(how: Server) -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            std::thread::spawn(move || serve(s, how));
        }
    });
    addr
}

fn serve(mut s: TcpStream, how: Server) -> Option<()> {
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let (mut to, mut got) = (s.try_clone().unwrap(), Vec::new());
    let mut more = |got: &mut Vec<u8>| {
        let mut some = [0; 4096];
        let n = s.read(&mut some).ok().filter(|n| *n > 0)?;
        got.extend_from_slice(&some[..n]);
        Some(())
    };
    let end = loop {
        match got.windows(4).position(|w| w == b"\r\n\r\n") {
            Some(at) => break at + 4,
            None => more(&mut got)?,
        }
    };
    let head = String::from_utf8(got[..end].to_vec()).unwrap().to_ascii_lowercase();
    match how {
        Server::Continues(after) => {
            assert!(head.contains("\r\nexpect: 100-continue\r\n"), "{head}");
            std::thread::sleep(Duration::from_millis(after));
            to.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").ok()?;
        }
        Server::Silent => {}
        Server::Refuses(after) => {
            std::thread::sleep(Duration::from_millis(after));
            to.write_all(b"HTTP/1.1 403 Forbidden\r\ncontent-length: 2\r\n\r\nno").ok()?;
            while more(&mut got).is_some() {}
            return None;
        }
    }
    let has_all = |body: &[u8]| if head.contains("chunked") { body.ends_with(b"0\r\n\r\n") } else { body.len() >= 4 };
    while !has_all(&got[end..]) {
        more(&mut got)?;
    }
    to.write_all(b"HTTP/1.1 201 Created\r\ncontent-length: 4\r\nconnection: close\r\n\r\ndone").ok()
}

/// A site whose clients may be silent for 300 ms, and its servers for two seconds.
fn yaml(server: SocketAddr, more: &str) -> String {
    format!("sites:\n  a.test:\n    to: [\"{server}\"]\n    retries: 0\n    timeouts: {{ client: 300ms, request: 2s, idle: 2s }}\n{more}")
}

/// What a client gets that sends its body only when it is asked for it, or when `patience` is over: whether it was asked,
/// and the status.
type Told = (bool, u16);

fn over_http1(p: SocketAddr, patience: Option<Duration>) -> Told {
    let mut s = connect(p);
    s.write_all(b"PUT /f HTTP/1.1\r\nhost: a.test\r\ncontent-length: 4\r\nexpect: 100-continue\r\n\r\n").unwrap();
    s.set_read_timeout(Some(patience.unwrap_or(Duration::from_secs(5)))).unwrap();
    let mut got = Vec::new();
    let first = read_resp(&mut s, &mut got, true);
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    match first {
        Some(r) if r.status != 100 => (false, r.status),
        first => {
            s.write_all(b"data").unwrap();
            (first.is_some(), read_resp(&mut s, &mut got, false).map_or(0, |r| r.status))
        }
    }
}

fn over_http2(p: SocketAddr, patience: Option<Duration>) -> Told {
    let mut c = h2c::Client::connect(p);
    let id = c.head("PUT", "a.test", "/f", &[("content-length", "4"), ("expect", "100-continue")], false);
    match patience {
        Some(time) => std::thread::sleep(time),
        None => {
            let first = c.status(id);
            if first != 100 {
                return (false, first);
            }
        }
    }
    c.data(id, b"data", true);
    let r = c.read(id);
    assert!(r.reset.is_none() || r.status != 201);
    (r.first_status == 100, r.status)
}

async fn over_http3(p: SocketAddr, patience: Option<Duration>) -> Told {
    let c = h3c::Client::connect(p, "a.test").await;
    let id = c.head("PUT", "a.test", "/f", &[("content-length", "4"), ("expect", "100-continue")], false);
    match patience {
        Some(time) => rt::sleep(time).await,
        None => {
            h3c::until("a first answer", || c.answer(id).first_status != 0).await;
            let first = c.answer(id).first_status;
            if first != 100 {
                return (false, first);
            }
        }
    }
    c.data(id, b"data", true);
    let r = c.read(id).await;
    (r.first_status == 100, r.status)
}

async fn all_versions(yaml: &str, patience: Option<Duration>) -> [Told; 3] {
    let p = proxy(yaml, HttpOptions::default());
    let one = client(move || over_http1(p, patience)).await;
    let two = client(move || over_http2(p, patience)).await;
    let three = over_http3(front3(&service(yaml, HttpOptions::default()), &["a.test"], None, Settings::default()), patience).await;
    [one, two, three]
}

#[test]
fn the_word_of_the_server_reaches_every_client() {
    rt::block_on(async {
        // Also when the server takes longer than a client may be silent.
        for after in [0, 700] {
            assert_eq!(all_versions(&yaml(server(Server::Continues(after)), ""), None).await, [(true, 201); 3], "after {after} ms");
        }
    });
}

#[test]
fn a_server_that_decides_without_the_body_is_heard() {
    rt::block_on(async {
        for after in [0, 700] {
            assert_eq!(all_versions(&yaml(server(Server::Refuses(after)), ""), None).await, [(false, 403); 3], "after {after} ms");
        }
    });
}

#[test]
fn a_client_goes_on_where_nobody_says_it() {
    rt::block_on(async {
        // It waits longer than it may be silent in the middle of a body.
        assert_eq!(all_versions(&yaml(server(Server::Silent), ""), Some(Duration::from_millis(600))).await, [(false, 201); 3]);
    });
}

/// Neither of the two says a word: that ends, and the client is the one who was to go on.
#[test]
fn two_that_wait_for_each_other_do_not_wait_for_ever() {
    rt::block_on(async {
        let p = proxy(&yaml(server(Server::Silent), ""), HttpOptions::default());
        let (status, took) = client(move || {
            let began = Instant::now();
            let mut s = connect(p);
            s.write_all(b"PUT /f HTTP/1.1\r\nhost: a.test\r\ncontent-length: 4\r\nexpect: 100-continue\r\n\r\n").unwrap();
            (read_resp(&mut s, &mut Vec::new(), false).unwrap().status, began.elapsed())
        })
        .await;
        assert_eq!(status, 408);
        assert!((Duration::from_millis(1900)..Duration::from_millis(3500)).contains(&took), "{took:?}");
    });
}

/// After it was asked for the body a client has as long as any other.
#[test]
fn who_was_asked_and_sends_nothing_is_late() {
    rt::block_on(async {
        let p = proxy(&yaml(server(Server::Continues(0)), ""), HttpOptions::default());
        client(move || {
            let mut s = connect(p);
            s.write_all(b"PUT /f HTTP/1.1\r\nhost: a.test\r\ncontent-length: 4\r\nexpect: 100-continue\r\n\r\n").unwrap();
            let mut got = Vec::new();
            assert_eq!(read_resp(&mut s, &mut got, true).unwrap().status, 100);
            s.write_all(b"da").unwrap();
            assert_eq!(read_resp(&mut s, &mut got, false).unwrap().status, 408);
        })
        .await;
    });
}

/// The rules want to see the body before any server is asked: the proxy says the word, once, and the server is not told
/// of it.
#[test]
fn rules_that_wait_for_the_body_ask_for_it() {
    rt::block_on(async {
        for rules in ["    http_request: [\"wait-for-body time 2s\"]\n", "    http_request: [\"wait-for-body time 2s\", \"deny if { req.body -m str other }\", \"wait-for-body time 1s\"]\n"] {
            let b = backend(|s| {
                assert!(s.header("expect").is_none() && s.body == b"data", "{}", s.head);
                b"HTTP/1.1 201 Created\r\ncontent-length: 0\r\n\r\n".to_vec()
            });
            assert_eq!(all_versions(&yaml(b.addr, rules), None).await, [(true, 201); 3]);
            assert_eq!(b.seen.borrow().len(), 3);
        }
    });
}

/// An application cannot say it.
#[test]
fn an_application_has_the_proxy_say_it() {
    rt::block_on(async {
        let a = fcgi::app(|got| {
            assert_eq!(got.body, b"data");
            fcgi::answer("Status: 201 Created\r\n\r\ndone")
        });
        let yaml = yaml(a.addr, "    fastcgi: { docroot: /srv }\n");
        assert_eq!(all_versions(&yaml, None).await, [(true, 201); 3]);
    });
}

/// What a server says on the way to its answer goes on over every version.
#[test]
fn other_words_before_the_answer_go_on_too() {
    rt::block_on(async {
        let hints = b"HTTP/1.1 103 Early Hints\r\nlink: </a.css>; rel=preload\r\nconnection: x-hop\r\nx-hop: 1\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\npage";
        let b = backend(move |_| hints.to_vec());
        let yaml = yaml(b.addr, "");
        let p = proxy(&yaml, HttpOptions::default());
        client(move || {
            let mut c = h2c::Client::connect(p);
            let id = c.send("GET", "a.test", "/", &[], None);
            let r = c.read(id);
            assert_eq!((r.first_status, r.status, r.body.as_slice(), r.header("link")), (103, 200, &b"page"[..], None));
        })
        .await;
        let c = h3c::Client::connect(front3(&service(&yaml, HttpOptions::default()), &["a.test"], None, Settings::default()), "a.test").await;
        let r = c.read(c.send("GET", "a.test", "/", &[], None)).await;
        assert_eq!((r.first_status, r.status, r.body.as_slice()), (103, 200, &b"page"[..]));
    });
}
