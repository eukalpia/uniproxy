//! A request, and an answer, mean the same to us and to those that we pass them on to: nothing goes
//! further that somebody could read in another way.

use crate::support;

use std::io::{Read, Write};

use support::h2c::Client;
use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

/// Sends `requests` one after the other over HTTP/1.1, and gives the answers.
fn ask(p: std::net::SocketAddr, requests: &[&str]) -> Vec<Resp> {
    let (mut s, mut pending) = (connect(p), Vec::new());
    let mut answer = |r: &&str| {
        s.write_all(r.as_bytes()).unwrap();
        read_resp(&mut s, &mut pending, false).expect(r)
    };
    requests.iter().map(&mut answer).collect()
}

#[test]
fn an_address_in_the_query_is_no_absolute_target() {
    rt::block_on(async {
        let b = backend(|_| ok("fine"));
        let yaml = format!("sites:\n  a.test:\n    acls: {{secret: \"path_beg /secret\"}}\n    http_request: [\"deny if secret\"]\n    to: [\"{}\"]\n", b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        let targets = ["/login?next=https://other.test/x", "/login?next=https://a.test/secret", "/x/https://a.test/secret", "http://a.test/plain?u=http://b.test/"];
        let answers = client(move || ask(p, &targets.map(|t| format!("GET {t} HTTP/1.1\r\nhost: a.test\r\n\r\n")).each_ref().map(String::as_str))).await;
        assert!(answers.iter().all(|a| a.status == 200), "{answers:?}");
        let seen: Vec<String> = b.seen.borrow().iter().map(|s| s.head.lines().next().unwrap().to_owned()).collect();
        assert_eq!(seen, ["GET /login?next=https://other.test/x HTTP/1.1", "GET /login?next=https://a.test/secret HTTP/1.1", "GET /x/https://a.test/secret HTTP/1.1", "GET /plain?u=http://b.test/ HTTP/1.1"]);
    });
}

#[test]
fn what_http1_cannot_say_does_not_come_in_over_http2() {
    rt::block_on(async {
        let b = backend(|_| ok("fine"));
        let p = proxy(&format!("sites:\n{}", site("\"*\"", b.addr)), HttpOptions::default());
        client(move || {
            let mut c = Client::connect(p);
            type Asked<'a> = (&'a str, &'a str, &'a str, &'a [(&'a str, &'a str)]);
            let bad: [Asked; 14] = [
                ("GET /admin HTTP/1.1", "a.test", "/", &[]),
                ("", "a.test", "/", &[]),
                ("GET", "a.test", "/x HTTP/1.1", &[]),
                ("GET", "a.test", "/x#y", &[]),
                ("GET", "a.test", "/x\u{1}", &[]),
                ("GET", "a.test", "*", &[]),
                ("GET", "a.test@b.test", "/", &[]),
                ("GET", "a.test/x", "/", &[]),
                ("GET", "a.test:99999", "/", &[]),
                ("GET", "a b", "/", &[]),
                ("GET", "a.test", "/", &[("host", "a.test"), ("host", "a.test")]),
                ("GET", "a.test", "/", &[("x-a", "b\u{1}c")]),
                ("GET", "a.test", "/", &[("x-a", "b\u{7f}c")]),
                ("GET", "a.test", "/", &[("x(a)", "b")]),
            ];
            for (method, authority, path, more) in bad {
                let id = c.send(method, authority, path, more, None);
                assert_eq!(c.read(id).reset, Some(uniproxy_h2::ErrorCode::PROTOCOL_ERROR), "{method} {authority} {path} {more:?}");
            }
            let id = c.send("GET", "a.test", "/good?x=(1)", &[("x-a", "b\tc")], None);
            assert_eq!(c.read(id).status, 200);
        })
        .await;
        assert_eq!(b.seen.borrow().len(), 1, "a server hears of none of them");
    });
}

#[test]
fn no_offer_of_http2_goes_on_whatever_stands_beside_it() {
    rt::block_on(async {
        let b = backend(|_| ok("fine"));
        let p = proxy(&format!("sites:\n{}", site("a.test", b.addr)), HttpOptions::default());
        client(move || {
            for offer in ["upgrade: websocket\r\nupgrade: h2c", "upgrade: h2c\r\nupgrade: websocket", "upgrade: websocket, H2C", "upgrade: ,"] {
                let answers = ask(p, &[&format!("GET / HTTP/1.1\r\nhost: a.test\r\nconnection: upgrade\r\n{offer}\r\n\r\n")]);
                assert_eq!(answers[0].status, 200, "{offer}");
            }
            ask(p, &["GET / HTTP/1.0\r\nhost: a.test\r\nconnection: upgrade, keep-alive\r\nupgrade: websocket\r\n\r\n"]);
        })
        .await;
        assert_eq!(b.seen.borrow().len(), 5);
        for seen in b.seen.borrow().iter() {
            assert_eq!((seen.header("upgrade"), seen.header("connection")), (None, None), "{}", seen.head);
        }
    });
}

#[test]
fn a_switch_to_what_nobody_asked_for_is_a_bad_answer() {
    rt::block_on(async {
        for (answer, status) in [
            ("connection: upgrade\r\nupgrade: WebSocket", 101),
            ("connection: upgrade\r\nupgrade: h2c", 502),
            ("connection: upgrade\r\nupgrade: other", 502),
            ("connection: upgrade\r\nupgrade: websocket\r\nupgrade: h2c", 502),
            ("connection: upgrade", 502),
            ("upgrade: websocket", 502),
        ] {
            let server = answering(format!("HTTP/1.1 101 Switching Protocols\r\n{answer}\r\n\r\n").as_bytes());
            let p = proxy(&format!("sites:\n{}", site("a.test", server)), HttpOptions::default());
            let got = client(move || {
                let mut s = connect(p);
                s.write_all(b"GET / HTTP/1.1\r\nhost: a.test\r\nconnection: upgrade\r\nupgrade: websocket\r\n\r\n").unwrap();
                let mut line = [0; 12];
                s.read_exact(&mut line).unwrap();
                String::from_utf8(line.to_vec()).unwrap()
            })
            .await;
            assert_eq!(got, format!("HTTP/1.1 {status}"), "{answer}");
        }
    });
}

/// What the client gets from a server that sends `before` and then a real answer.
async fn interim(before: String, request: &'static str) -> String {
    let server = answering(format!("{before}HTTP/1.1 200 OK\r\ncontent-length: 4\r\nconnection: close\r\n\r\ndone").as_bytes());
    let p = proxy(&format!("sites:\n{}", site("a.test", server)), HttpOptions::default());
    client(move || {
        let mut s = connect(p);
        s.write_all(request.as_bytes()).unwrap();
        let mut all = String::new();
        s.read_to_string(&mut all).unwrap();
        all
    })
    .await
}

#[test]
fn an_interim_answer_is_read_and_written_anew() {
    const GET: &str = "GET / HTTP/1.1\r\nhost: a.test\r\nconnection: close\r\n\r\n";
    rt::block_on(async {
        let hints = "HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\nContent-Length: 40\r\nTransfer-Encoding: chunked\r\nConnection: x-hop\r\nX-Hop: 1\r\n\r\n";
        let got = interim(hints.into(), GET).await;
        assert!(got.starts_with("HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\nHTTP/1.1 200 OK\r\n") && got.ends_with("done"), "{got}");
        // Nobody asked for this one, and a client of HTTP/1.0 knows none.
        assert!(interim("HTTP/1.1 100 Continue\r\n\r\n".into(), GET).await.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(interim(hints.into(), "GET / HTTP/1.0\r\nhost: a.test\r\n\r\n").await.starts_with("HTTP/1.1 200 OK\r\n"));
        for bad in ["HTTP/1.1 103 Early Hints\nX: y\n\n", "HTTP/1.1 103 Early Hints\r\nbad name: y\r\n\r\n"] {
            let got = interim(bad.into(), GET).await;
            assert!(got.starts_with("HTTP/1.1 502 "), "{bad}: {got}");
        }
        let endless = "HTTP/1.1 102 Processing\r\n\r\n".repeat(101);
        let got = interim(endless, GET).await;
        assert!(got.contains("\r\n\r\nHTTP/1.1 502 ") && !got.contains("200 OK"), "{}", &got[got.len() - 200..]);
    });
}

#[test]
fn a_client_cannot_take_away_what_a_rule_has_written() {
    rt::block_on(async {
        let b = backend(|_| ok("fine"));
        let yaml = format!(
            "sites:\n  a.test:\n    http_request:\n      - \"set-header X-User alice\"\n      - \"add-header X-Group staff\"\n      - \"set-header X-Forwarded-Proto gopher\"\n      - \"del-header X-Bad\"\n    to: [\"{}\"]\n",
            b.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        client(move || ask(p, &["GET / HTTP/1.1\r\nhost: a.test\r\nx-own: 1\r\nx-hop: 2\r\nx-forwarded-for: 1.2.3.4\r\nx-forwarded-proto: https\r\nconnection: x-user, X-Group, x-hop, x-forwarded-for, x-forwarded-proto\r\n\r\n"])).await;
        let seen = b.seen.borrow();
        let said = |name: &str| seen[0].header(name);
        assert_eq!((said("x-user").as_deref(), said("x-group").as_deref(), said("x-own").as_deref()), (Some("alice"), Some("staff"), Some("1")));
        assert_eq!((said("x-hop"), said("connection")), (None, None));
        assert_eq!(said("x-forwarded-for").as_deref(), Some("127.0.0.1"), "of a client nobody believes it");
        let protos = seen[0].head.lines().filter(|l| l.to_ascii_lowercase().starts_with("x-forwarded-proto:")).count();
        assert_eq!((said("x-forwarded-proto").as_deref(), protos), (Some("gopher"), 1));
    });
}

#[test]
fn a_site_that_wants_certificates_is_not_served_in_the_clear() {
    rt::block_on(async {
        let b = backend(|_| ok("fine"));
        let of = |verify: &str| format!("sites:\n  a.test:\n    client_auth: {{ca: /unused.pem, verify: {verify}}}\n    to: [\"{}\"]\n", b.addr);
        let ps = [proxy(&of("required"), HttpOptions::default()), proxy(&of("optional"), HttpOptions::default())];
        let status = client(move || ps.map(|p| get_host(p, "a.test"))).await;
        assert_eq!(status, [Some(421), Some(200)]);
        assert_eq!(b.seen.borrow().len(), 1);
    });
}

#[test]
fn a_body_that_is_all_framing_is_refused() {
    rt::block_on(async {
        let b = backend(|_| ok("fine"));
        let yaml = format!("sites:\n  a.test:\n    http_request: [\"wait-for-body time 5s\"]\n    to: [\"{}\"]\n", b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        let status = client(move || {
            let mut s = connect(p);
            s.write_all(b"POST / HTTP/1.1\r\nhost: a.test\r\ntransfer-encoding: chunked\r\n\r\n").unwrap();
            let chunk = format!("1;{}\r\na\r\n", "x".repeat(2000));
            let mut sent = 0;
            while sent < 4 << 20 && s.write_all(chunk.as_bytes()).is_ok() {
                sent += chunk.len();
            }
            read_resp(&mut s, &mut Vec::new(), false).map(|r| r.status)
        })
        .await;
        assert!(status.is_none_or(|s| s == 400), "{status:?}"); // `None`: it still sent when we had enough
        assert!(b.seen.borrow().is_empty());
    });
}
