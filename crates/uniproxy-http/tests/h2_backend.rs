//! HTTP/2 to the servers, as gRPC needs it.

use crate::support;

use std::io::Write;
use std::rc::Rc;
use std::time::{Duration, Instant};

use support::h2c::Client;
use support::h2s::{H2Seen, h2_backend, h2_backend_with, h2_serve};
use support::*;
use uniproxy_h2conn::{ErrorCode, Event, Settings};
use uniproxy_http::HttpOptions;
use uniproxy_rt::{self as rt, TcpListener};

fn site_h2(backend: std::net::SocketAddr, more: &str) -> String {
    format!("sites:\n  a.test:\n    to: \"h2c://{backend}\"\n{more}")
}

fn opts() -> HttpOptions {
    HttpOptions::default()
}

/// Every request whose stream this event ends.
fn ended(ev: Option<&Event>) -> Option<u32> {
    match ev? {
        Event::Request { stream, end_stream: true, .. }
        | Event::Data { stream, end_stream: true, .. }
        | Event::Trailers { stream, .. } => Some(*stream),
        _ => None,
    }
}

#[test]
fn an_http1_request_goes_out_as_http2_and_its_answer_comes_back() {
    rt::block_on(async {
        let b = h2_backend(|c, ev| {
            if let Some(id) = ended(ev) {
                c.head(id, &[(":status", "200"), ("content-length", "5"), ("x-one", "1"), ("x-one", "2")], false);
                c.body(id, b"hello", Some(&[]));
            }
        });
        let rule = "    http_response:\n      - 'set-header x-spoken \"%[bc_http_major] %[res.ver] %[bc_settings_streams_limit]\"'\n";
        let p = proxy(&site_h2(b.addr, rule), opts());
        let r = client(move || {
            one(p, b"POST /a?b=c HTTP/1.1\r\nHost: a.test\r\nX-Mixed: Case\r\nConnection: x-gone\r\nX-Gone: 1\r\nTE: gzip\r\nContent-Length: 4\r\n\r\nbody").unwrap()
        })
        .await;
        assert_eq!((r.status, &r.body[..]), (200, &b"hello"[..]));
        assert!(r.head.starts_with("HTTP/1.1 200 OK\r\n"), "{}", r.head);
        assert_eq!(r.head.matches("x-one: ").count(), 2);
        assert_eq!(r.header("x-spoken").as_deref(), Some("2 2.0 100"));
        let seen = &b.seen.borrow()[0];
        for (name, value) in [(":method", "POST"), (":scheme", "http"), (":authority", "a.test"), (":path", "/a?b=c"), ("x-mixed", "Case"), ("te", "trailers"), ("content-length", "4"), ("x-forwarded-for", "127.0.0.1")] {
            assert_eq!(seen.header(name), Some(value), "{name}");
        }
        for name in ["host", "connection", "x-gone", "transfer-encoding", "keep-alive"] {
            assert_eq!(seen.header(name), None, "{name}");
        }
        assert_eq!(seen.body, b"body");
        assert_eq!(seen.headers.iter().filter(|(n, _)| n == "te").count(), 1);
    });
}

#[test]
fn large_bodies_pass_unchanged_both_ways() {
    rt::block_on(async {
        let b = h2_backend(|c, ev| {
            if let Some(id) = ended(ev) {
                let body: Vec<u8> = (0..700_000u32).map(|i| (i % 251) as u8).collect();
                c.answer(id, &body);
            }
        });
        let p = proxy(&site_h2(b.addr, ""), opts());
        let want: Vec<u8> = (0..700_000u32).map(|i| (i % 251) as u8).collect();
        let sent: Vec<u8> = (0..500_000u32).map(|i| (i % 241) as u8).collect();
        let body = sent.clone();
        let (by_length, chunked, h2) = client(move || {
            let mut s = connect(p);
            s.write_all(format!("POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes()).unwrap();
            s.write_all(&body).unwrap();
            let mut pending = Vec::new();
            let by_length = read_resp(&mut s, &mut pending, false).unwrap();
            s.write_all(b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
            for part in body.chunks(33_333) {
                s.write_all(format!("{:x}\r\n", part.len()).as_bytes()).unwrap();
                s.write_all(part).unwrap();
                s.write_all(b"\r\n").unwrap();
            }
            s.write_all(b"0\r\n\r\n").unwrap();
            let chunked = read_resp(&mut s, &mut pending, false).unwrap();
            let mut c = Client::connect(p);
            let id = c.send("POST", "a.test", "/", &[], Some(&body));
            (by_length, chunked, c.read(id))
        })
        .await;
        assert_eq!((by_length.status, chunked.status, h2.status), (200, 200, 200));
        assert!(by_length.body == want && chunked.body == want && h2.body == want);
        assert_eq!(chunked.header("transfer-encoding").as_deref(), Some("chunked"));
        assert!(b.seen.borrow().iter().all(|r| r.body == sent));
        assert_eq!(b.connections.get(), 1, "one connection for all of them");
    });
}

/// A gRPC call: the status is in the trailers.
#[test]
fn trailers_pass_in_both_directions() {
    rt::block_on(async {
        let b = h2_backend(|c, ev| {
            if let Some(id) = ended(ev) {
                c.head(id, &[(":status", "200"), ("content-type", "application/grpc")], false);
                c.body(id, b"\0\0\0\0\x02hi", Some(&[("grpc-status", "0"), ("grpc-message", "fine"), ("content-length", "9")]));
            }
        });
        let p = proxy(&site_h2(b.addr, ""), opts());
        let r = client(move || {
            let mut c = Client::connect(p);
            let id = c.head("POST", "a.test", "/pkg.Service/Method", &[("te", "trailers"), ("content-type", "application/grpc")], false);
            c.data(id, b"\0\0\0\0\x01x", false);
            c.trailers(id, &[("x-checksum", "7"), ("host", "evil.test")]);
            c.read(id)
        })
        .await;
        assert_eq!((r.status, &r.body[..]), (200, &b"\0\0\0\0\x02hi"[..]));
        let got: Vec<_> = r.trailers.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
        assert_eq!(got, [("grpc-status", "0"), ("grpc-message", "fine")], "content-length has no place there");
        let seen = &b.seen.borrow()[0];
        assert_eq!(seen.body, b"\0\0\0\0\x01x");
        assert_eq!(seen.trailers, [("x-checksum".to_string(), "7".to_string())]);
    });
}

/// An error of a gRPC server: one HEADERS frame, with everything in it.
#[test]
fn an_answer_without_a_body_keeps_its_fields() {
    rt::block_on(async {
        let b = h2_backend(|c, ev| {
            if let Some(id) = ended(ev) {
                c.head(id, &[(":status", "200"), ("content-type", "application/grpc"), ("grpc-status", "12")], true);
            }
        });
        let p = proxy(&site_h2(b.addr, ""), opts());
        let (h2, h1) = client(move || {
            let mut c = Client::connect(p);
            let id = c.send("POST", "a.test", "/x", &[("te", "trailers")], Some(b"\0\0\0\0\0"));
            (c.read(id), one(p, b"GET /x HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap())
        })
        .await;
        assert_eq!((h2.status, h2.header("grpc-status")), (200, Some("12")));
        assert_eq!((h1.status, h1.header("grpc-status").as_deref(), h1.header("content-length").as_deref()), (200, Some("12"), Some("0")));
    });
}

/// Trailers go to an HTTP/1 client only if it says that it wants them.
#[test]
fn an_http1_client_gets_trailers_when_it_asks() {
    rt::block_on(async {
        let b = h2_backend(|c, ev| {
            if let Some(id) = ended(ev) {
                c.head(id, &[(":status", "200")], false);
                c.body(id, b"x", Some(&[("x-sum", "5")]));
            }
        });
        let p = proxy(&site_h2(b.addr, ""), opts());
        let raw = |te: &'static str| {
            client(move || {
                use std::io::Read;
                let mut s = connect(p);
                s.write_all(format!("GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close, te\r\n{te}\r\n").as_bytes()).unwrap();
                let mut all = String::new();
                s.read_to_string(&mut all).unwrap();
                all
            })
        };
        assert!(raw("TE: trailers\r\n").await.ends_with("\r\n\r\n1\r\nx\r\n0\r\nx-sum: 5\r\n\r\n"));
        assert!(raw("").await.ends_with("\r\n\r\n1\r\nx\r\n0\r\n\r\n"));
    });
}

/// Both sides talk at the same time, as a bidirectional gRPC stream does.
#[test]
fn messages_flow_both_ways_while_the_call_is_open() {
    rt::block_on(async {
        let b = h2_backend(|c, ev| match ev {
            Some(Event::Request { stream, .. }) => c.head(*stream, &[(":status", "200")], false),
            Some(Event::Data { stream, data, end_stream }) => {
                let data = data.to_ascii_uppercase();
                c.body(*stream, &data, end_stream.then_some(&[("grpc-status", "0")][..]));
            }
            _ => {}
        });
        let p = proxy(&site_h2(b.addr, ""), opts());
        client(move || {
            let mut c = Client::connect(p);
            let id = c.head("POST", "a.test", "/chat", &[], false);
            let mut want = Vec::new();
            for word in ["one", "two", "three"] {
                c.data(id, word.as_bytes(), false);
                want.extend_from_slice(word.to_ascii_uppercase().as_bytes());
                assert_eq!(c.read_part(id, want.len()), want);
            }
            c.data(id, b"bye", true);
            let r = c.read(id);
            assert_eq!((r.body, r.trailers[0].0.as_str()), (b"ONETWOTHREEBYE".to_vec(), "grpc-status"));
        })
        .await;
    });
}

#[test]
fn a_burst_of_requests_shares_one_connection() {
    rt::block_on(async {
        let b = h2_backend(|c, ev| {
            if let Some(id) = ended(ev) {
                c.answer(id, b"ok");
            }
        });
        let p = proxy(&site_h2(b.addr, ""), opts());
        client(move || {
            let all: Vec<_> = (0..40)
                .map(|_| std::thread::spawn(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap().status))
                .collect();
            assert!(all.into_iter().all(|t| t.join().unwrap() == 200));
        })
        .await;
        assert_eq!((b.connections.get(), b.seen.borrow().len()), (1, 40));
    });
}

/// More requests than one connection takes at a time: another one is opened.
#[test]
fn a_full_connection_gets_company() {
    rt::block_on(async {
        let b = h2_backend(|c, ev| {
            // Nothing is answered before 130 requests are here (on any connection).
            thread_local!(static WAITING: std::cell::RefCell<Vec<(u32, u32)>> = const { std::cell::RefCell::new(Vec::new()) });
            if let Some(id) = ended(ev) {
                WAITING.with_borrow_mut(|w| w.push((c.number, id)));
            }
            WAITING.with_borrow_mut(|w| {
                static GO: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
                if w.len() >= 130 {
                    GO.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                if GO.load(std::sync::atomic::Ordering::Relaxed) {
                    let number = c.number;
                    w.retain(|&(n, id)| {
                        if n == number {
                            c.answer(id, b"ok");
                        }
                        n != number
                    });
                }
            });
        });
        let p = proxy(&site_h2(b.addr, ""), opts());
        client(move || {
            let mut c: Vec<_> = (0..2).map(|_| Client::connect(p)).collect();
            let ids: Vec<_> = (0..130).map(|i| (i % 2, c[i % 2].send("GET", "a.test", "/", &[], None))).collect();
            assert!(ids.into_iter().all(|(i, id)| c[i].read(id).status == 200));
        })
        .await;
        assert_eq!(b.connections.get(), 2);
    });
}

/// "I have not looked at it" is no failure of the request, whatever its method is.
#[test]
fn a_refused_request_is_sent_again() {
    rt::block_on(async {
        let b = h2_backend(|c, ev| match ev {
            Some(Event::Request { stream: 1, .. }) => c.h2.send_reset(1, ErrorCode::REFUSED_STREAM).unwrap(),
            ev => {
                if let Some(id) = ended(ev).filter(|&id| id != 1) {
                    c.answer(id, b"second");
                }
            }
        });
        let p = proxy(&site_h2(b.addr, ""), opts());
        let (h1, h2) = client(move || {
            let h1 = one(p, b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 2\r\n\r\nhi").unwrap();
            let mut c = Client::connect(p);
            let id = c.send("POST", "a.test", "/", &[], Some(b"hi"));
            (h1, c.read(id))
        })
        .await;
        assert_eq!((h1.status, &h1.body[..]), (200, &b"second"[..]));
        assert_eq!((h2.status, &h2.body[..]), (200, &b"second"[..]));
        assert!(b.seen.borrow().iter().filter(|r| r.stream != 1).all(|r| r.body == b"hi"));
    });
}

/// A server that refuses everything gets a few tries, not an endless loop.
#[test]
fn refusals_come_to_an_end() {
    rt::block_on(async {
        let b = h2_backend(|c, ev| {
            if let Some(Event::Request { stream, .. }) = ev {
                c.h2.send_reset(*stream, ErrorCode::REFUSED_STREAM).unwrap();
            }
        });
        let p = proxy(&site_h2(b.addr, "    retries: 0\n"), opts());
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 503);
        assert_eq!(b.seen.borrow().len(), 4);
    });
}

/// The start of the body is gone, so we cannot send the request again. An HTTP/2 client is told
/// that nobody has looked at it, and does so itself.
#[test]
fn a_refused_upload_is_refused_to_the_client() {
    rt::block_on(async {
        let b = h2_backend(|c, ev| {
            if let Some(Event::Data { stream, .. }) = ev {
                let _ = c.h2.send_reset(*stream, ErrorCode::REFUSED_STREAM);
            }
        });
        let p = proxy(&site_h2(b.addr, ""), opts());
        let (h2, h1) = client(move || {
            let mut c = Client::connect(p);
            let id = c.head("POST", "a.test", "/", &[], false);
            c.data(id, b"part", false);
            let mut s = connect(p);
            s.write_all(b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 9\r\n\r\npart").unwrap();
            (c.read(id), read_resp(&mut s, &mut Vec::new(), false).unwrap())
        })
        .await;
        assert_eq!((h2.status, h2.reset), (0, Some(ErrorCode::REFUSED_STREAM)));
        assert_eq!(h1.status, 503);
    });
}

/// A server that ends every request with an error is asked once, also on a shared connection.
#[test]
fn a_server_that_always_resets_is_not_asked_for_ever() {
    rt::block_on(async {
        let b = h2_backend(|c, ev| {
            if let Some(Event::Request { stream, headers, .. }) = ev {
                match headers.iter().any(|(n, v)| n == b":path" && v == b"/ok") {
                    true => c.answer(*stream, b"ok"),
                    false => c.h2.send_reset(*stream, ErrorCode::INTERNAL_ERROR).unwrap(),
                }
            }
        });
        let p = proxy(&site_h2(b.addr, ""), opts());
        let (fine, broken) = client(move || {
            let mut c = Client::connect(p);
            let id = c.send("GET", "a.test", "/ok", &[], None);
            let fine = c.read(id).status;
            let id = c.send("PUT", "a.test", "/broken", &[], Some(&[b'x'; 10_000]));
            (fine, c.read(id).status)
        })
        .await;
        assert_eq!((fine, broken), (200, 502));
        assert_eq!(b.seen.borrow().len(), 2);
    });
}

/// GOAWAY: the requests above the last stream go to a new connection, the others finish.
#[test]
fn a_server_that_goes_away_loses_no_request() {
    rt::block_on(async {
        let b = h2_backend(|c, ev| {
            let Some(id) = ended(ev) else { return };
            match (c.number, id) {
                // The first connection answers its first request, and says that it has not
                // looked at any other.
                (0, 1) => {}
                (0, 3) => {
                    uniproxy_h2::frame::encode_goaway(&mut c.raw, 1, ErrorCode::NO_ERROR, b"").unwrap();
                    c.answer(1, b"old");
                }
                (0, _) => {}
                _ => c.answer(id, b"new"),
            }
        });
        let p = proxy(&site_h2(b.addr, ""), opts());
        let (first, second, third) = client(move || {
            let mut c = Client::connect(p);
            let a = c.send("POST", "a.test", "/1", &[], Some(b"1"));
            std::thread::sleep(Duration::from_millis(30));
            let b = c.send("POST", "a.test", "/2", &[], Some(b"2"));
            let (a, b) = (c.read(a), c.read(b));
            let d = c.send("GET", "a.test", "/3", &[], None);
            (a, b, c.read(d))
        })
        .await;
        assert_eq!((first.status, &first.body[..]), (200, &b"old"[..]));
        assert_eq!((second.status, &second.body[..]), (200, &b"new"[..]));
        assert_eq!((third.status, &third.body[..]), (200, &b"new"[..]));
        assert_eq!(b.connections.get(), 2);
    });
}

/// A server that gave a request up has seen it: that is an error, not a refusal.
#[test]
fn a_reset_by_the_server_is_a_502() {
    rt::block_on(async {
        let b = h2_backend(|c, ev| {
            if let Some(id) = ended(ev) {
                c.h2.send_reset(id, ErrorCode::INTERNAL_ERROR).unwrap();
            }
        });
        let p = proxy(&site_h2(b.addr, ""), opts());
        let r = client(move || one(p, b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 0\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 502);
        assert_eq!(b.seen.borrow().len(), 1);
    });
}

#[test]
fn the_server_learns_that_the_client_gave_up() {
    rt::block_on(async {
        let b = h2_backend(|c, ev| {
            if let Some(Event::Request { stream, .. }) = ev {
                c.head(*stream, &[(":status", "200")], false);
                c.body(*stream, b"first", None);
            }
        });
        let p = proxy(&site_h2(b.addr, ""), opts());
        client(move || {
            let mut c = Client::connect(p);
            let id = c.send("GET", "a.test", "/stream", &[], None);
            assert_eq!(c.read_part(id, 5), b"first");
            c.reset(id);
            std::thread::sleep(Duration::from_millis(50));
        })
        .await;
        b.until(|seen| seen[0].reset == Some(ErrorCode::CANCEL)).await;
    });
}

/// All requests share a connection, so a client that does not read must not stop the others.
#[test]
fn a_client_that_does_not_read_holds_up_only_itself() {
    rt::block_on(async {
        let b = h2_backend(|c, ev| {
            if let Some(Event::Request { stream, headers, .. }) = ev {
                let big = headers.iter().any(|(n, v)| n == b":path" && v == b"/big");
                c.answer(*stream, &vec![b'x'; if big { 30_000_000 } else { 100_000 }]);
            }
        });
        let p = proxy(&site_h2(b.addr, ""), opts());
        client(move || {
            let mut slow: Vec<_> = (0..8).map(|_| connect(p)).collect();
            for s in &mut slow {
                s.write_all(b"GET /big HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            }
            std::thread::sleep(Duration::from_millis(200));
            let t = Instant::now();
            for _ in 0..20 {
                let r = one(p, b"GET /small HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
                assert_eq!((r.status, r.body.len()), (200, 100_000));
            }
            assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
        })
        .await;
        assert_eq!(b.connections.get(), 1);
    });
}

#[test]
fn a_server_that_speaks_only_http1_is_a_502() {
    rt::block_on(async {
        let b = backend(|_| ok("no"));
        let p = proxy(&site_h2(b.addr, "    retries: 0\n"), opts());
        let t = Instant::now();
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 502);
        assert!(t.elapsed() < Duration::from_secs(5));
    });
}

/// The server says how large a head may be. Nobody waits for an answer to one that it does not get.
#[test]
fn a_head_that_the_server_does_not_take_is_refused_at_once() {
    rt::block_on(async {
        let b = h2_backend_with(Settings { max_header_list_size: 1000, ..Settings::default() }, |c, ev| {
            if let Some(Event::Request { stream, .. }) = ev {
                c.head(*stream, &[(":status", "200")], true);
            }
        });
        let p = proxy(&site_h2(b.addr, ""), opts());
        let (status, took) = client(move || {
            let of = |more: &str| one(p, format!("GET / HTTP/1.1\r\nhost: a.test\r\nx-more: {more}\r\n\r\n").as_bytes()).unwrap().status;
            let first = of("");
            let since = std::time::Instant::now();
            ([first, of(&"x".repeat(2000)), of("")], since.elapsed())
        })
        .await;
        assert_eq!(status, [200, 431, 200]);
        assert!(took < Duration::from_secs(5), "{took:?}");
    });
}

#[test]
fn answers_that_have_no_body_have_none() {
    rt::block_on(async {
        let b = h2_backend(|c, ev| {
            if let Some(Event::Request { stream, headers, .. }) = ev {
                match headers.get(b":path").unwrap() {
                    b"/head" => c.head(*stream, &[(":status", "200"), ("content-length", "77")], true),
                    b"/204" => c.head(*stream, &[(":status", "204")], true),
                    _ => c.head(*stream, &[(":status", "304"), ("etag", "\"a\""), ("content-length", "9")], true),
                }
            }
        });
        let p = proxy(&site_h2(b.addr, ""), opts());
        client(move || {
            // On one connection: what follows an answer must be the next answer.
            let mut s = connect(p);
            let mut pending = Vec::new();
            let mut ask = |method: &str, path: &str| {
                s.write_all(format!("{method} {path} HTTP/1.1\r\nHost: a.test\r\n\r\n").as_bytes()).unwrap();
                let r = read_resp(&mut s, &mut pending, method == "HEAD").unwrap();
                (r.status, r.header("content-length"))
            };
            assert_eq!(ask("HEAD", "/head"), (200, Some("77".into())));
            assert_eq!(ask("GET", "/204"), (204, None));
            assert_eq!(ask("GET", "/304").0, 304);
            assert_eq!(ask("HEAD", "/head"), (200, Some("77".into())));
        })
        .await;
    });
}

/// A connection without requests is closed, and the next request opens a new one.
#[test]
fn an_unused_connection_is_closed_in_time() {
    rt::block_on(async {
        let b = h2_backend(|c, ev| {
            if let Some(id) = ended(ev) {
                c.answer(id, b"ok");
            }
        });
        let p = proxy(&site_h2(b.addr, "    pool_purge_delay: 1s\n"), opts());
        for want in [1, 2] {
            let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
            assert_eq!((r.status, b.connections.get()), (200, want));
            rt::sleep(Duration::from_millis(1800)).await;
        }
    });
}

/// Over TLS the server chooses: one that knows only HTTP/1.1 gets that.
#[test]
fn over_tls_the_server_chooses_the_protocol() {
    use uniproxy_tls::{CertStore, TlsStream, server_config};
    for (alpn, http2) in [(&[&b"h2"[..], b"http/1.1"][..], true), (&[&b"http/1.1"[..]][..], false)] {
        let ck = rcgen::generate_simple_self_signed(vec!["backend.internal".to_string()]).unwrap();
        let mut store = CertStore::new();
        store.add_pem(ck.cert.pem().as_bytes(), ck.signing_key.serialize_pem().as_bytes()).unwrap();
        let dir = std::env::temp_dir().join(format!("uniproxy-h2-backend-{}-{http2}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ca.pem"), ck.cert.pem()).unwrap();
        let tls = server_config(std::sync::Arc::new(store), alpn).unwrap();
        rt::block_on(async {
            let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let addr = l.local_addr().unwrap();
            let seen: Rc<std::cell::RefCell<Vec<H2Seen>>> = Rc::default();
            let seen2 = seen.clone();
            rt::spawn(async move {
                while let Ok((tcp, _)) = l.accept().await {
                    let (tls, seen) = (tls.clone(), seen2.clone());
                    rt::spawn(async move {
                        let Ok(s) = TlsStream::accept(tcp, tls, Duration::from_secs(5)).await else { return };
                        if s.alpn() == Some(b"h2") {
                            h2_serve(&s, 0, &seen, &|c, ev| {
                                if let Some(id) = ended(ev) {
                                    c.answer(id, b"two");
                                }
                            })
                            .await;
                            return;
                        }
                        let mut buf = Some(rt::buf_pool().get());
                        while let Ok(n) = uniproxy_http::io::read_head(&s, &mut buf, 16_384, Duration::from_secs(5)).await {
                            buf.as_mut().unwrap().advance(n);
                            let _ = s.send_all(uniproxy_buf::Buf::from_vec(ok("one"))).await;
                        }
                    });
                }
            });
            let yaml = format!(
                "sites:\n  a.test:\n    to: \"h2://{addr}\"\n    backend_tls: {{ ca: \"{}\", sni: backend.internal }}\n    health: off\n",
                dir.join("ca.pem").display()
            );
            let p = proxy(&yaml, opts());
            let answers = client(move || [0; 3].map(|_| one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap().body)).await;
            let want: &[u8] = if http2 { b"two" } else { b"one" };
            assert!(answers.iter().all(|a| a == want), "{answers:?}");
            if http2 {
                assert_eq!(seen.borrow()[0].header(":scheme"), Some("https"));
            }
        });
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// With `send_proxy` a connection names its client, and only that client's requests share it.
#[test]
fn a_connection_that_names_a_client_is_shared_by_its_requests_only() {
    use uniproxy_core::{lb, tcp};
    rt::block_on(async {
        let b = h2_backend(|c, ev| {
            if let Some(id) = ended(ev) {
                c.answer(id, b"ok");
            }
        });
        // In front of the server: lets nothing through that does not begin with a PROXY header.
        let door = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = door.local_addr().unwrap();
        let second = Duration::from_secs(1);
        let cfg = tcp::TcpProxyConfig {
                stick: None,
            connect_timeout: second,
            queue_timeout: second,
            patience: (second * 10).into(),
            retries: 0,
            abort_on_close: false,
            accept_proxy: true.into(), tls: None,
            gate: uniproxy_core::gate::Gate::new("t", 100, uniproxy_core::gate::Global::new(100)),
            proxy_header_timeout: second,
            rules: None,
        };
        let clients = Rc::new(std::cell::RefCell::new(Vec::new()));
        let told = clients.clone();
        let journal: uniproxy_core::visit::Journal = Rc::new(move |v| told.borrow_mut().push(v.ends.client.inet().unwrap()));
        let to = lb::Pool::with_limits(vec![lb::ServerSpec::new(lb::Addrs::named(b.addr.to_string(), vec![b.addr]))], lb::Algo::RoundRobin);
        rt::spawn(tcp::serve(rt::LocalAccept::Own(door), to.picker(0), Rc::new(cfg), Default::default(), Some(journal)));

        let yaml = format!("sites:\n  a.test:\n    pool_purge_delay: 1s\n    to:\n      - addr: \"h2c://{addr}\"\n        send_proxy: v2\n");
        let p = proxy(&yaml, opts());
        let from = client(move || {
            let mut from = Vec::new();
            for _ in 0..2 {
                let mut s = connect(p);
                from.push(s.local_addr().unwrap());
                let mut pending = Vec::new();
                for _ in 0..3 {
                    s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
                    assert_eq!(read_resp(&mut s, &mut pending, false).unwrap().status, 200);
                }
            }
            from
        })
        .await;
        assert_eq!((b.connections.get(), b.seen.borrow().len()), (2, 6));
        // They end when nobody uses them, in any order, and only then is told who they were for.
        let started = Instant::now();
        while clients.borrow().len() < 2 {
            assert!(started.elapsed() < second * 5, "{clients:?}");
            rt::sleep(Duration::from_millis(20)).await;
        }
        assert!(from.iter().all(|c| clients.borrow().contains(c)), "{clients:?} are not {from:?}");
    });
}

/// The same for a request whose body is on its way: it is not the server's fault, and nobody says so.
#[test]
fn a_head_that_the_server_does_not_take_is_refused_with_a_body_too() {
    rt::block_on(async {
        let b = h2_backend_with(Settings { max_header_list_size: 1000, ..Settings::default() }, |c, ev| {
            if let Some(Event::Request { stream, .. }) = ev {
                c.head(*stream, &[(":status", "200")], true);
            }
        });
        let watched = format!("sites:\n  a.test:\n    to: [{{addr: \"{}\", http2: true, check: {{ observe: layer7, error_limit: 1, on_error: mark-down }}}}]\n    health: {{ path: /up, every: 1h }}\n", b.addr);
        let p = proxy(&watched, opts());
        let statuses = client(move || {
            let of = |more: &str| {
                let mut s = connect(p);
                write!(s, "POST / HTTP/1.1\r\nhost: a.test\r\ncontent-length: 9\r\nx-more: {more}\r\n\r\npart").unwrap();
                read_resp(&mut s, &mut Vec::new(), false).unwrap().status
            };
            let get = || one(p, b"GET / HTTP/1.1\r\nhost: a.test\r\n\r\n").unwrap().status;
            [get(), of(&"x".repeat(2000)), of(&"x".repeat(2000)), get()]
        })
        .await;
        assert_eq!(statuses, [200, 431, 431, 200]);
    });
}

/// The server has seen enough of a body that it does not want, before the first piece of it has gone.
#[test]
fn an_answer_that_comes_before_the_first_of_the_body_gets_through() {
    rt::block_on(async {
        let small = Settings { initial_window_size: 10, ..Settings::default() };
        let b = h2_backend_with(small, |c, ev| {
            if let Some(Event::Request { stream, .. }) = ev {
                c.head(*stream, &[(":status", "401"), ("x-why", "no token")], true);
                let _ = c.h2.send_reset(*stream, ErrorCode::NO_ERROR);
            }
        });
        let p = proxy(&site_h2(b.addr, ""), opts());
        let r = client(move || {
            // (The window of the server holds from the second request on.)
            assert_eq!(one(p, b"GET / HTTP/1.1\r\nhost: a.test\r\n\r\n").unwrap().status, 401);
            let mut s = connect(p);
            s.write_all(format!("POST / HTTP/1.1\r\nhost: a.test\r\ncontent-length: 100000\r\n\r\n{}", "x".repeat(5000)).as_bytes()).unwrap();
            read_resp(&mut s, &mut Vec::new(), false).unwrap()
        })
        .await;
        assert_eq!((r.status, r.header("x-why").as_deref()), (401, Some("no token")));
    });
}
