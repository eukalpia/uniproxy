//! Trailers of a chunked upload that goes on to an HTTP/2 server: as many as the limit of fields
//! allows, whatever the size of the request head is.

use std::io::Write;
use std::time::Duration;

use crate::support;

use support::h2s::h2_backend;
use support::*;
use uniproxy_h2conn::Event;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

/// The stream of a request that has ended.
fn ended(ev: Option<&Event>) -> Option<u32> {
    match ev? {
        Event::Request { stream, end_stream: true, .. } | Event::Data { stream, end_stream: true, .. } | Event::Trailers { stream, .. } => Some(*stream),
        _ => None,
    }
}

#[test]
fn trailers_are_not_counted_against_the_lines_of_the_head() {
    rt::block_on(async {
        let b = h2_backend(|c, ev| {
            if let Some(id) = ended(ev) {
                c.answer(id, b"ok");
            }
        });
        let yaml = format!("sites:\n  a.test:\n    to: \"h2c://{}\"\n", b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        // The head has four lines, and six trailer fields come after it: the limit of fields is 101.
        // The body comes in pieces, so that its framing is read after the head went on.
        let status = client(move || {
            let mut c = connect(p);
            c.write_all(b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n").unwrap();
            std::thread::sleep(Duration::from_millis(100));
            c.write_all(b"0\r\nx-a: 1\r\nx-b: 2\r\nx-c: 3\r\nx-d: 4\r\nx-e: 5\r\nx-f: 6\r\n\r\n").unwrap();
            read_resp(&mut c, &mut Vec::new(), false).unwrap().status
        })
        .await;
        assert_eq!(status, 200);
        let seen = &b.seen.borrow()[0];
        assert_eq!(seen.trailers.len(), 6);
    });
}

/// A server of HTTP/2 may send trailers though it has told the length of the body. Clients of HTTP/2 and HTTP/3 get
/// them, and one of HTTP/1.1 gets the body with its length.
#[test]
fn trailers_come_behind_a_body_whose_length_was_told() {
    use std::time::Instant;
    use support::front3::front3;
    use uniproxy_quic::Settings;
    rt::block_on(async {
        let b = h2_backend(|c, ev| {
            let Some(Event::Request { stream, headers, .. }) = ev else { return };
            let path = headers.get(b":path").unwrap().to_vec();
            let sum: &[(&str, &str)] = &[("grpc-status", "0"), ("server-timing", "db;dur=5"), ("content-length", "7")];
            let body: &[u8] = if path.starts_with(b"/empty") { b"" } else { b"page" };
            let length = body.len().to_string();
            c.head(*stream, &[(":status", "200"), ("content-length", &length), ("content-type", "text/html")], false);
            // One of each ends without any, with a frame of its own.
            c.body(*stream, body, Some(if path.ends_with(b"none") { &[] } else { &sum[..2] }));
        });
        for more in ["", "    compress: { min_size: 1b }\n"] {
            let yaml = format!("sites:\n  a.test:\n    to: \"h2c://{}\"\n{more}", b.addr);
            let p = proxy(&yaml, HttpOptions::default());
            let front = front3(&service(&yaml, HttpOptions::default()), &["a.test"], None, Settings::default());
            let c3 = h3c::Client::connect(front, "a.test").await;
            for (path, body, has) in [("/page", &b"page"[..], true), ("/empty", b"", true), ("/page/none", b"page", false), ("/empty/none", b"", false)] {
                let began = Instant::now();
                let expected: Vec<(String, String)> = if has { vec![("grpc-status".into(), "0".into()), ("server-timing".into(), "db;dur=5".into())] } else { Vec::new() };
                let (r, plain) = client(move || {
                    let mut c = h2c::Client::connect(p);
                    let id = c.send("GET", "a.test", path, &[], None);
                    let r = c.read(id);
                    let mut s = connect(p);
                    let mut rest = Vec::new();
                    let plain: Vec<_> = (0..2)
                        .map(|_| {
                            s.write_all(format!("GET {path} HTTP/1.1\r\nHost: a.test\r\nTE: trailers\r\nConnection: te\r\n\r\n").as_bytes()).unwrap();
                            read_resp(&mut s, &mut rest, false).unwrap()
                        })
                        .collect();
                    (r, plain)
                })
                .await;
                let length = body.len().to_string();
                assert_eq!((r.status, r.body.as_slice(), &r.trailers, r.header("content-length"), r.reset), (200, body, &expected, Some(length.as_str()), None), "{path}{more}");
                for r in plain {
                    assert_eq!((r.body.as_slice(), r.header("content-length")), (body, Some(length.clone())), "{path}");
                }
                let r = c3.read(c3.send("GET", "a.test", path, &[], None)).await;
                assert_eq!((r.status, r.body.as_slice(), &r.trailers), (200, body, &expected), "{path}{more}");
                assert!(began.elapsed() < Duration::from_secs(2), "nobody waits for more: {:?}", began.elapsed());
            }
        }
    });
}

/// A body that is here is given, whatever becomes of the server after it.
#[test]
fn a_server_that_ends_no_answer_does_not_keep_the_body() {
    rt::block_on(async {
        let b = h2_backend(|c, ev| {
            if let Some(Event::Request { stream, .. }) = ev {
                c.head(*stream, &[(":status", "200"), ("content-length", "4")], false);
                c.body(*stream, b"page", None);
            }
        });
        let p = proxy(&format!("sites:\n  a.test:\n    to: \"h2c://{}\"\n    timeouts: {{ idle: 400ms }}\n", b.addr), HttpOptions::default());
        client(move || {
            let mut c = h2c::Client::connect(p);
            let id = c.send("GET", "a.test", "/", &[], None);
            assert_eq!(c.read_part(id, 4), b"page");
            let r = c.read(id);
            assert_eq!((r.status, r.reset, r.trailers.len()), (200, None, 0));
        })
        .await;
    });
}
