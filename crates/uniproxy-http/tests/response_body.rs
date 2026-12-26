//! Rules that look at the body of a response: `res.body`, `http-response wait-for-body`.

use crate::support;

use std::io::Write;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

/// A site in front of `at` with these response rules, and `more` lines.
fn site_with(at: SocketAddr, rules: &[&str], more: &str) -> SocketAddr {
    let rules: String = rules.iter().map(|r| format!("      - {r:?}\n")).collect();
    proxy(&format!("sites:\n  a.test:\n    to: [\"{at}\"]\n    health: off\n    http_response:\n{rules}{more}"), HttpOptions::default())
}

fn get(p: SocketAddr, path: &str) -> Resp {
    one(p, format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n\r\n").as_bytes()).unwrap()
}

fn numbered(n: usize) -> Vec<u8> {
    (0..n).flat_map(|i| format!("{i},").into_bytes()).collect()
}

const SEEN: &str = "set-header X-Seen \"%[res.body_len] %[res.body_size] %[res.body,bytes(0,5)]\"";

fn origin(s: &Seen) -> Vec<u8> {
    let head = "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n";
    let body = numbered(30_000);
    match s.head.split(' ').nth(1).unwrap() {
        "/length" => [format!("{head}content-length: {}\r\n\r\n", body.len()).as_bytes(), &body].concat(),
        "/small" => format!("{head}content-length: 5\r\n\r\nhello").into_bytes(),
        "/chunked" => {
            let mut out = format!("{head}transfer-encoding: chunked\r\n\r\n").into_bytes();
            for part in body.chunks(1000) {
                out.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
                out.extend_from_slice(part);
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(b"0\r\n\r\n");
            out
        }
        "/closed" => [format!("{head}connection: close\r\n\r\n").as_bytes(), &body].concat(),
        "/gzip" => {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            e.write_all(&body).unwrap();
            let body = e.finish().unwrap();
            [format!("{head}content-encoding: gzip\r\ncontent-length: {}\r\n\r\n", body.len()).as_bytes(), &body].concat()
        }
        _ => b"HTTP/1.1 204 No Content\r\n\r\n".to_vec(),
    }
}

#[test]
fn rules_see_the_body_that_they_have_waited_for_and_the_client_gets_all_of_it() {
    rt::block_on(async {
        let b = backend(origin);
        let p = site_with(b.addr, &["wait-for-body time 5s at-least 10000", SEEN], "    decompress: { response: auto }\n");
        let paths = ["/length", "/chunked", "/closed", "/gzip", "/small"];
        let answers = client(move || paths.map(|path| get(p, path))).await;
        for (path, r) in paths.iter().zip(&answers) {
            let whole = if *path == "/small" { b"hello".to_vec() } else { numbered(30_000) };
            assert!(r.status == 200 && r.body == whole, "{path}: {} bytes", r.body.len());
            let seen = r.header("x-seen").unwrap();
            let [len, size, begin] = seen.split(' ').collect::<Vec<_>>()[..] else { panic!("{path}: {seen}") };
            let (len, size): (usize, usize) = (len.parse().unwrap(), size.parse().unwrap());
            match *path {
                "/small" => assert_eq!((len, size, begin), (5, 5, "hello")),
                "/length" => assert!(len >= 10_000 && size == whole.len() && begin == "0,1,2", "{seen}"),
                _ => assert!(len >= 10_000 && size == len && begin == "0,1,2", "{path}: {seen}"),
            }
        }
        // The connections to the server go on being used, except the one that ended.
        assert_eq!(b.connections.get(), 2);
        assert_eq!(client(move || get(p, "/none")).await.status, 204, "nothing to wait for");
    });
}

#[test]
fn an_answer_is_refused_for_what_is_in_it() {
    rt::block_on(async {
        let b = backend(|s| ok(if s.head.contains("/bad") { "a secret word" } else { "nothing of note" }));
        let p = site_with(b.addr, &["wait-for-body time 5s", "deny deny_status 502 if { res.body -m sub secret }"], "");
        let answers = client(move || [get(p, "/good"), get(p, "/bad")]).await;
        assert_eq!((answers[0].status, answers[0].body.as_slice()), (200, &b"nothing of note"[..]));
        assert!(answers[1].status == 502 && !String::from_utf8_lossy(&answers[1].body).contains("secret"));
    });
}

/// A server that sends the head and `first`, and the rest after a while.
fn slow(first: &'static str, rest: &'static str, after: Duration) -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let at = l.local_addr().unwrap();
    std::thread::spawn(move || {
        while let Ok((mut s, _)) = l.accept() {
            std::thread::spawn(move || {
                let _ = std::io::Read::read(&mut s, &mut [0; 4096]);
                let _ = write!(s, "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{first}", first.len() + rest.len());
                std::thread::sleep(after);
                let _ = s.write_all(rest.as_bytes());
                std::thread::sleep(after);
            });
        }
    });
    at
}

#[test]
fn a_body_that_does_not_come_is_a_504_unless_that_does_not_matter() {
    rt::block_on(async {
        let at = slow("begin", " and end", Duration::from_millis(700));
        let strict = site_with(at, &["wait-for-body time 200ms", SEEN], "");
        let lax = site_with(at, &["wait-for-body time 200ms no-fail", SEEN], "");
        let patient = site_with(at, &["wait-for-body time 5s use-large-buffer", SEEN], "");
        let (began, answers) = (Instant::now(), client(move || [get(strict, "/"), get(lax, "/"), get(patient, "/")]).await);
        assert_eq!(answers[0].status, 504);
        let of = |i: usize| (answers[i].status, String::from_utf8_lossy(&answers[i].body).into_owned(), answers[i].header("x-seen").unwrap());
        assert_eq!(of(1), (200, "begin and end".into(), "5 13 begin".into()));
        assert_eq!(of(2), (200, "begin and end".into(), "13 13 begin".into()));
        assert!(began.elapsed() < Duration::from_secs(5));
    });
}

/// Sends `first`, waits for 400 ms, sends `rest`, and reads the answer.
fn in_two_parts(p: SocketAddr, path: &str, first: &str, rest: &str) -> Resp {
    let mut s = connect(p);
    let len = first.len() + rest.len();
    write!(s, "POST {path} HTTP/1.1\r\nHost: a.test\r\nContent-Length: {len}\r\n\r\n{first}").unwrap();
    std::thread::sleep(Duration::from_millis(400));
    // (It may have been answered already.)
    let _ = s.write_all(rest.as_bytes());
    read_resp(&mut s, &mut Vec::new(), false).unwrap()
}

#[test]
fn a_route_that_does_not_wait_for_the_body_does_not_open_the_others() {
    rt::block_on(async {
        let b = backend(|s| ok(&s.body.len().to_string()));
        let yaml = format!(
            "sites:\n  a.test:\n    routes:\n      - path: /quick\n        to: [\"{0}\"]\n        health: off\n        http_request: [\"wait-for-body time 100ms no-fail\", \"set-header X-Begin %[req.body]\"]\n      - to: [\"{0}\"]\n        health: off\n        http_request: [\"deny if {{ req.body -m sub evil }}\"]\n",
            b.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        let answers = client(move || [in_two_parts(p, "/quick", "abc", "evil"), in_two_parts(p, "/other", "abc", "evil"), in_two_parts(p, "/other", "abc", "good")]).await;
        assert_eq!(answers.each_ref().map(|r| r.status), [200, 403, 200]);
        assert_eq!(b.seen.borrow()[0].header("x-begin").as_deref(), Some("abc"));
    });
}

#[test]
fn a_request_whose_body_does_not_come_may_go_on_as_well() {
    rt::block_on(async {
        let b = backend(|s| ok(&s.body.len().to_string()));
        let rules = "    http_request:\n      - \"wait-for-body time 100ms no-fail\"\n      - \"set-header X-Begin %[req.body]\"\n";
        let p = proxy(&format!("sites:\n  a.test:\n    to: [\"{}\"]\n    health: off\n{rules}", b.addr), HttpOptions::default());
        let answer = client(move || in_two_parts(p, "/", "abc", "defghi")).await;
        assert_eq!((answer.status, answer.body.as_slice()), (200, &b"9"[..]));
        assert_eq!(b.seen.borrow()[0].header("x-begin").as_deref(), Some("abc"));
    });
}

/// A server that sends the pieces of the answer for a path, each after a pause.
fn in_pieces(pieces: impl Fn(&str) -> Vec<(u64, Vec<u8>)> + Send + Sync + 'static) -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let (at, pieces) = (l.local_addr().unwrap(), std::sync::Arc::new(pieces));
    std::thread::spawn(move || {
        while let Ok((mut s, _)) = l.accept() {
            let pieces = pieces.clone();
            std::thread::spawn(move || {
                let mut head = [0; 4096];
                while let Ok(n @ 1..) = std::io::Read::read(&mut s, &mut head) {
                    let path = String::from_utf8_lossy(&head[..n]).split(' ').nth(1).unwrap().to_owned();
                    for (pause, piece) in pieces(&path) {
                        std::thread::sleep(Duration::from_millis(pause));
                        let _ = s.write_all(&piece);
                    }
                }
            });
        }
    });
    at
}

/// The wait is over in the middle of a compressed body, and nothing of what has come of it is lost.
#[test]
fn a_compressed_body_goes_on_after_a_wait_that_was_in_vain() {
    rt::block_on(async {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(&numbered(30_000)).unwrap();
        let packed = e.finish().unwrap();
        let at = in_pieces(move |path| {
            let head = "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-encoding: gzip\r\n";
            let (some, rest) = packed.split_at(1000);
            match path {
                "/length" => vec![(0, [format!("{head}content-length: {}\r\n\r\n", packed.len()).as_bytes(), some].concat()), (500, rest.to_vec())],
                // The silence falls into the size of a chunk.
                _ => {
                    let size = format!("{:x}\r\n", rest.len());
                    let (begin, end) = size.split_at(1);
                    let first = [format!("{head}transfer-encoding: chunked\r\n\r\n3e8\r\n").as_bytes(), some, b"\r\n", begin.as_bytes()].concat();
                    vec![(0, first), (500, [end.as_bytes(), rest, b"\r\n0\r\n\r\n"].concat())]
                }
            }
        });
        let p = site_with(at, &["wait-for-body time 150ms at-least 30000 no-fail", SEEN], "    decompress: { response: auto }\n");
        for path in ["/length", "/chunked"] {
            let r = client(move || get(p, path)).await;
            assert!(r.status == 200 && r.body == numbered(30_000), "{path}: {} {} bytes", r.status, r.body.len());
        }
    });
}

/// The wait is over while the page waits for one that it includes.
#[test]
fn an_include_is_not_lost_when_the_wait_is_over() {
    rt::block_on(async {
        let at = in_pieces(|path| {
            let html = |body: &str| format!("HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: {}\r\n\r\n{body}", body.len()).into_bytes();
            if path == "/slow" { vec![(400, html("included"))] } else { vec![(0, html("<b><!--#include virtual=\"/slow\" --></b>"))] }
        });
        let rules = ["wait-for-body time 100ms no-fail if { path / }", SEEN];
        let p = site_with(at, &rules, "    ssi: on\n");
        let r = client(move || get(p, "/")).await;
        assert_eq!((r.status, String::from_utf8_lossy(&r.body).as_ref()), (200, "<b>included</b>"));
    });
}
