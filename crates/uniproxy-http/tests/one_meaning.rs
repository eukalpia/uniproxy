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
        let targets = ["/login?next=https://other.test/x", "/login?next=https://a.test/secret", "/x/https://a.test/secret", "http://a.test/plain?u=http://b.test/", "http://a.test"];
        let answers = client(move || ask(p, &targets.map(|t| format!("GET {t} HTTP/1.1\r\nhost: a.test\r\n\r\n")).each_ref().map(String::as_str))).await;
        assert!(answers.iter().all(|a| a.status == 200), "{answers:?}");
        let seen: Vec<String> = b.seen.borrow().iter().map(|s| s.head.lines().next().unwrap().to_owned()).collect();
        assert_eq!(seen, [
            "GET /login?next=https://other.test/x HTTP/1.1",
            "GET /login?next=https://a.test/secret HTTP/1.1",
            "GET /x/https://a.test/secret HTTP/1.1",
            "GET /plain?u=http://b.test/ HTTP/1.1",
            "GET / HTTP/1.1",
        ]);
        // A query without a path in absolute-form has no origin-form on the wire and is refused.
        let bare_query = client(move || one(p, b"GET http://a.test?a=1 HTTP/1.1\r\nhost: a.test\r\n\r\n").unwrap().status).await;
        assert_eq!(bare_query, 400);
        // If `split_target` ever sees one (e.g., from a rewrite), it still produces valid origin-form.
        assert_eq!(uniproxy_http::head::split_target(b"http://a.test?a=1"), (Some(&b"a.test"[..]), std::borrow::Cow::Owned(b"/?a=1".to_vec())));
        assert_eq!(uniproxy_http::head::split_target(b"1://a.test/x"), (None, std::borrow::Cow::Borrowed(&b"1://a.test/x"[..])));
    });
}

#[test]
fn absolute_target_with_empty_or_invalid_authority_is_refused() {
    rt::block_on(async {
        let b = backend(|_| ok("fine"));
        let yaml = format!("sites:\n  \"*\":\n    to: [\"{}\"]\n", b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        let answers = client(move || {
            [
                "GET http:///admin HTTP/1.0\r\n\r\n",
                "GET http://u@a.test/admin HTTP/1.0\r\n\r\n",
            ]
            .map(|r| one(p, r.as_bytes()).unwrap().status)
        })
        .await;
        assert_eq!(answers, [400, 400]);
        assert!(b.seen.borrow().is_empty());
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
            for offer in [
                "upgrade: websocket\r\nupgrade: h2c",
                "upgrade: h2c\r\nupgrade: websocket",
                "upgrade: websocket, H2C",
                "upgrade: h2c /1",
                "upgrade: websocket bad",
                "upgrade: ,",
            ] {
                let answers = ask(p, &[&format!("GET / HTTP/1.1\r\nhost: a.test\r\nconnection: upgrade\r\n{offer}\r\n\r\n")]);
                assert_eq!(answers[0].status, 200, "{offer}");
            }
            ask(p, &["GET / HTTP/1.0\r\nhost: a.test\r\nconnection: upgrade, keep-alive\r\nupgrade: websocket\r\n\r\n"]);
        })
        .await;
        assert_eq!(b.seen.borrow().len(), 7);
        for seen in b.seen.borrow().iter() {
            assert_eq!((seen.header("upgrade"), seen.header("connection")), (None, None), "{}", seen.head);
        }
    });
}

#[test]
fn rules_that_clear_connection_or_method_prevent_upgrade() {
    rt::block_on(async {
        let b = backend(|_| ok("fine"));
        let yaml = format!(
            "sites:\n  a.test:\n    http_request:\n      - \"del-header Connection if {{ path /drop-conn }}\"\n      - \"set-method POST if {{ path /to-post }}\"\n    to: [\"{}\"]\n",
            b.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        client(move || {
            for path in ["/drop-conn", "/to-post"] {
                let answers = ask(p, &[&format!("GET {path} HTTP/1.1\r\nhost: a.test\r\nconnection: upgrade\r\nupgrade: websocket\r\n\r\n")]);
                assert_eq!(answers[0].status, 200, "{path}");
            }
        })
        .await;
        assert_eq!(b.seen.borrow().len(), 2);
        for seen in b.seen.borrow().iter() {
            assert_eq!((seen.header("upgrade"), seen.header("connection")), (None, None), "{}", seen.head);
        }
    });
}

#[test]
fn a_websocket_switch_must_prove_the_clients_key() {
    rt::block_on(async {
        const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
        const GOOD: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
        for (extra, status) in [
            (format!("sec-websocket-accept: {GOOD}\r\n"), 101),
            (String::new(), 502),
            ("sec-websocket-accept: wrong\r\n".to_string(), 502),
            (format!("sec-websocket-accept: {GOOD}\r\nsec-websocket-accept: wrong\r\n"), 502),
        ] {
            let server = answering(format!("HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: websocket\r\n{extra}\r\n").as_bytes());
            let p = proxy(&format!("sites:\n{}", site("a.test", server)), HttpOptions::default());
            let got = client(move || {
                let mut s = connect(p);
                let req = format!("GET / HTTP/1.1\r\nhost: a.test\r\nconnection: upgrade\r\nupgrade: websocket\r\nsec-websocket-key: {KEY}\r\n\r\n");
                s.write_all(req.as_bytes()).unwrap();
                let mut line = [0; 12];
                s.read_exact(&mut line).unwrap();
                String::from_utf8(line.to_vec()).unwrap()
            })
            .await;
            assert_eq!(got, format!("HTTP/1.1 {status}"), "{extra:?}");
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
fn interim_answers_do_not_extend_the_response_head_timeout() {
    use std::net::TcpListener;
    use std::time::Duration;
    for (body_len, label) in [(0usize, "whole"), (32 * 1024, "streaming")] {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 4096];
            let mut got = Vec::new();
            while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut buf) {
                    Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                    _ => return,
                }
            }
            let head_end = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            let mut read = got.len() - head_end;
            while read < body_len {
                match s.read(&mut buf) {
                    Ok(n) if n > 0 => read += n,
                    _ => return,
                }
            }
            // Drip 102 Processing faster than the 250ms request timeout for >1s total.
            for _ in 0..10 {
                std::thread::sleep(Duration::from_millis(80));
                if s.write_all(b"HTTP/1.1 102 Processing\r\n\r\n").is_err() {
                    return;
                }
            }
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
        });
        rt::block_on(async move {
            let yaml = format!("sites:\n  a.test:\n    to: [\"{addr}\"]\n    timeouts: {{ request: 250ms, idle: 2s, client: 2s }}\n");
            let p = proxy(&yaml, HttpOptions::default());
            let got = client(move || {
                let mut s = connect(p);
                let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                if body_len == 0 {
                    s.write_all(b"GET / HTTP/1.1\r\nhost: a.test\r\nconnection: close\r\n\r\n").unwrap();
                } else {
                    let head = format!("POST / HTTP/1.1\r\nhost: a.test\r\ncontent-length: {body_len}\r\nconnection: close\r\n\r\n");
                    s.write_all(head.as_bytes()).unwrap();
                    s.write_all(&vec![b'a'; body_len]).unwrap();
                }
                let mut all = String::new();
                let _ = s.read_to_string(&mut all);
                all
            })
            .await;
            assert!(got.contains("HTTP/1.1 504 ") && !got.contains("200 OK"), "{label}: {got}");
        });
    }
}

#[test]
fn expect_continue_is_answered_once_when_body_was_buffered() {
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::time::Duration;
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = s.read(&mut buf).unwrap();
        tx.send(String::from_utf8_lossy(&buf[..n]).into_owned()).unwrap();
        // Even if the server sends an unsolicited 100, the client already got one.
        let _ = s.write_all(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok");
    });
    rt::block_on(async move {
        let yaml = format!("sites:\n  a.test:\n    http_request: [\"wait-for-body time 2s\"]\n    to: [\"{addr}\"]\n");
        let p = proxy(&yaml, HttpOptions::default());
        let got = client(move || {
            let mut s = connect(p);
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            s.write_all(b"POST / HTTP/1.1\r\nhost: a.test\r\nexpect: 100-continue\r\ncontent-length: 4\r\nconnection: close\r\n\r\n").unwrap();
            let mut first = [0u8; 25];
            s.read_exact(&mut first).unwrap();
            assert_eq!(&first, b"HTTP/1.1 100 Continue\r\n\r\n");
            s.write_all(b"body").unwrap();
            let mut rest = String::new();
            s.read_to_string(&mut rest).unwrap();
            rest
        })
        .await;
        assert!(got.starts_with("HTTP/1.1 200 OK\r\n") && got.ends_with("ok"), "duplicate 100 or bad answer: {got:?}");
        let seen = rx.recv().unwrap().to_ascii_lowercase();
        assert!(!seen.contains("\r\nexpect:"), "server still received expect header: {seen}");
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
fn connection_nominated_headers_do_not_leak_through_add_header_or_strip_response_fields() {
    rt::block_on(async {
        let body = "hello world ".repeat(20);
        let b = backend(move |_| {
            format!(
                "HTTP/1.1 200 OK\r\nconnection: strict-transport-security, x-frame-options, content-encoding, set-cookie, x-hop\r\nx-hop: secret\r\ncontent-type: text/plain\r\ncontent-length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes()
        });
        let yaml = format!(
            "sites:\n  a.test:\n    compress: {{ algorithms: [gzip], min_size: 16b }}\n    http_request:\n      - \"add-header X-Group staff\"\n    http_response:\n      - \"set-header Strict-Transport-Security max-age=31536000\"\n    http_after_response:\n      - \"set-header X-Frame-Options DENY\"\n    routes:\n      - cookie: {{ name: SRV, mode: insert }}\n        to:\n          - {{ addr: \"{}\", cookie: s1 }}\n",
            b.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        let answers = client(move || {
            ask(
                p,
                &["GET / HTTP/1.1\r\nhost: a.test\r\naccept-encoding: gzip\r\nx-group: admin\r\nconnection: x-group\r\n\r\n"],
            )
        })
        .await;
        // Client's Connection-listed X-Group must be stripped before add-header runs.
        let seen = b.seen.borrow();
        let groups: Vec<&str> = seen[0]
            .head
            .lines()
            .filter_map(|l| l.split_once(": "))
            .filter(|(n, _)| n.eq_ignore_ascii_case("x-group"))
            .map(|(_, v)| v)
            .collect();
        assert_eq!(groups, ["staff"], "hop-by-hop client header leaked alongside add-header: {}", seen[0].head);

        // Backend's Connection header must strip X-Hop, but never strip rule, compression, or cookie headers.
        let a = &answers[0];
        assert_eq!(a.status, 200);
        assert_eq!(a.header("x-hop"), None, "backend hop-by-hop leaked: {}", a.head);
        assert_eq!(a.header("strict-transport-security").as_deref(), Some("max-age=31536000"), "{}", a.head);
        assert_eq!(a.header("x-frame-options").as_deref(), Some("DENY"), "{}", a.head);
        assert_eq!(a.header("content-encoding").as_deref(), Some("gzip"), "{}", a.head);
        assert!(a.header("set-cookie").is_some_and(|v| v.contains("SRV=s1")), "{}", a.head);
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

#[test]
fn max_body_is_enforced_while_waiting_for_a_chunked_body() {
    rt::block_on(async {
        let b = backend(|_| ok("fine"));
        let yaml = format!(
            "limits: {{ max_body: 64b }}\nsites:\n  a.test:\n    http_request:\n      - \"wait-for-body time 2s\"\n      - \"return status 200 content-type text/plain string ok\"\n    to: [\"{}\"]\n",
            b.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        let status = client(move || {
            let payload = "x".repeat(200);
            let req = format!(
                "POST / HTTP/1.1\r\nhost: a.test\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n{:x}\r\n{payload}\r\n0\r\n\r\n",
                payload.len()
            );
            one(p, req.as_bytes()).map(|r| r.status)
        })
        .await;
        assert_eq!(status, Some(413));
        // HTTP/2 request without content-length exceeding max_body during wait-for-body is also 413.
        let h2_status = client(move || {
            let mut c = Client::connect(p);
            let payload = vec![b'x'; 200];
            let id = c.send("POST", "a.test", "/", &[], Some(&payload));
            c.read(id).status
        })
        .await;
        assert_eq!(h2_status, 413);
        assert!(b.seen.borrow().is_empty());
    });
}

#[test]
fn an_answer_whose_end_nobody_can_know_is_none() {
    rt::block_on(async {
        for (head, status, connections) in [
            ("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked", 200, 1),
            ("HTTP/1.1 200 OK\r\ntransfer-encoding: gzip, chunked", 502, 2),
            ("HTTP/1.1 200 OK\r\ntransfer-encoding: gzip", 502, 2),
            ("HTTP/1.0 200 OK\r\ntransfer-encoding: chunked", 502, 2),
            // It has an end, but whether the server means the same one is not sure.
            ("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\ncontent-length: 3", 200, 2),
            ("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\ncontent-length: 0", 200, 2),
        ] {
            let b = backend(move |_| format!("{head}\r\n\r\n2\r\nok\r\n0\r\n\r\n").into_bytes());
            let p = proxy(&format!("sites:\n{}", site("a.test", b.addr)), HttpOptions::default());
            let get = "GET / HTTP/1.1\r\nhost: a.test\r\n\r\n";
            let answers = client(move || [(); 2].map(|()| ask(p, &[get]).remove(0).status)).await;
            assert_eq!((answers, b.connections.get()), ([status; 2], connections), "{head}");
        }
    });
}

#[test]
fn a_rule_that_changes_the_status_changes_the_body_with_it() {
    rt::block_on(async {
        let b = backend(|seen| match seen.head.contains("/304") {
            true => b"HTTP/1.1 304 Not Modified\r\netag: \"a\"\r\n\r\n".to_vec(),
            false => ok("a body"),
        });
        let yaml = format!(
            "sites:\n  a.test:\n    http_request:\n      - \"return status 204 content-type text/plain string gone if {{ path /own }}\"\n    http_response:\n      - \"set-status 204 if {{ status 200 }} {{ capture.req.uri /none }}\"\n      - \"set-status 200 if {{ status 304 }}\"\n      - \"set-status 103 if {{ capture.req.uri /early }}\"\n    to: [\"{}\"]\n",
            b.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        // One connection: what is too much in one answer would be the next.
        let answers = client(move || {
            let of = ["/none", "/plain", "/304", "/early", "/own", "/plain"].map(|path| format!("GET {path} HTTP/1.1\r\nhost: a.test\r\n\r\n"));
            ask(p, &of.each_ref().map(String::as_str))
        })
        .await;
        let got: Vec<_> = answers.iter().map(|a| (a.status, a.header("content-length"), a.body.len())).collect();
        let six = Some("6".to_string());
        assert_eq!(got, [(204, None, 0), (200, six.clone(), 6), (200, Some("0".into()), 0), (200, six.clone(), 6), (204, None, 0), (200, six, 6)]);
    });
}

#[test]
fn set_status_204_on_a_file_omits_content_length_and_keeps_connection_aligned() {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("status204-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a.txt"), "hello world").unwrap();
    rt::block_on(async {
        let yaml = format!(
            "sites:\n  a.test:\n    files: {{ root: \"{}\" }}\n    http_response:\n      - \"set-status 204 if {{ path /a.txt }}\"\n",
            dir.display()
        );
        let p = proxy(&yaml, HttpOptions::default());
        let answers = client(move || {
            ask(
                p,
                &[
                    "GET /a.txt HTTP/1.1\r\nhost: a.test\r\n\r\n",
                    "GET /missing HTTP/1.1\r\nhost: a.test\r\n\r\n",
                ],
            )
        })
        .await;
        assert_eq!((answers[0].status, answers[0].header("content-length"), answers[0].body.len()), (204, None, 0), "{}", answers[0].head);
        assert_eq!(answers[1].status, 404);
    });
    let _ = std::fs::remove_dir_all(&dir);
}

/// A server that says more than it was asked for: the next client must not get that.
#[test]
fn what_a_server_says_unasked_is_nobodys_answer() {
    use std::net::TcpListener;
    use std::time::Duration;
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let (said, hear) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for (n, mut s) in l.incoming().flatten().enumerate() {
            let said = said.clone();
            std::thread::spawn(move || {
                let mut buf = [0; 4096];
                while s.read(&mut buf).is_ok_and(|n| n > 0) {
                    s.write_all(&ok(&n.to_string())).unwrap();
                    std::thread::sleep(Duration::from_millis(30));
                    let _ = s.write_all(&ok("not for you"));
                    let _ = said.send(());
                }
            });
        }
    });
    rt::block_on(async {
        let p = proxy(&format!("sites:\n{}", site("a.test", addr)), HttpOptions::default());
        let bodies = client(move || {
            [(); 3].map(|()| {
                let body = one(p, b"GET / HTTP/1.1\r\nhost: a.test\r\n\r\n").unwrap().body;
                // The next request comes when it has been said. (What comes after a request is its answer.)
                hear.recv_timeout(Duration::from_secs(10)).unwrap();
                std::thread::sleep(Duration::from_millis(50));
                String::from_utf8(body).unwrap()
            })
        })
        .await;
        assert_eq!(bodies, ["0", "1", "2"]);
    });
}

#[test]
fn a_field_that_we_write_is_there_once() {
    rt::block_on(async {
        let b = backend(|_| ok("fine"));
        let yaml = format!("sites:\n  a.test:\n    options: {{send_name_header: X-Server}}\n    routes:\n      - headers: {{set: {{Host: inner.test}}}}\n        to: [\"{}\"]\n", b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        client(move || ask(p, &["GET / HTTP/1.1\r\nhost: a.test\r\nx-server: evil\r\n\r\n"])).await;
        let seen = b.seen.borrow();
        let all = |name: &str| seen[0].head.lines().filter_map(|l| l.split_once(": ")).filter(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.to_owned()).collect::<Vec<_>>();
        assert_eq!(all("host"), ["inner.test"]);
        assert_eq!(all("x-server"), [b.addr.to_string()]);
        assert_eq!(all("x-forwarded-host"), ["a.test"]);
        for name in ["Content-Length", "transfer-encoding", "Connection"] {
            let yaml = format!("sites:\n  a.test:\n    to: a:1\n    response_headers: {{set: {{{name}: \"5\"}}}}\n");
            assert!(uniproxy_config::from_yaml(&yaml, "t.yaml").is_err(), "{name}");
        }
    });
}

#[test]
fn send_name_header_and_unique_id_cannot_duplicate_or_inject_framing_fields() {
    rt::block_on(async {
        let b = backend(|_| ok("fine"));
        // 1. send_name_header colliding with headers.set must still appear only once.
        let yaml = format!(
            "sites:\n  a.test:\n    options: {{ send_name_header: X-Server }}\n    routes:\n      - headers: {{ set: {{ X-Server: static }} }}\n        to: [\"{}\"]\n",
            b.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        client(move || ask(p, &["GET / HTTP/1.1\r\nhost: a.test\r\n\r\n"])).await;
        let first = b.seen.borrow()[0].head.clone();
        let x_servers: Vec<_> = first
            .lines()
            .filter_map(|l| l.split_once(": "))
            .filter(|(n, _)| n.eq_ignore_ascii_case("x-server"))
            .map(|(_, v)| v.to_owned())
            .collect();
        assert_eq!(x_servers, [b.addr.to_string()]);

        // 2. Control bytes rendered into unique_id must not split the request head.
        let b2 = backend(|_| ok("fine"));
        let yaml2 = format!(
            "sites:\n  a.test:\n    unique_id: {{ format: \"id-%[req.hdr(x-in),b64dec]\", header: X-Uid }}\n    to: [\"{}\"]\n",
            b2.addr
        );
        let p2 = proxy(&yaml2, HttpOptions::default());
        // "DQpYLUluamVjdGVkOiAx" decodes to "\r\nX-Injected: 1"
        client(move || ask(p2, &["GET / HTTP/1.1\r\nhost: a.test\r\nx-in: DQpYLUluamVjdGVkOiAx\r\n\r\n"])).await;
        let head = b2.seen.borrow()[0].head.clone();
        assert!(!head.to_ascii_lowercase().contains("\r\nx-injected:"), "unique_id must not split the request head: {head}");

        // 3. Framing names in send_name_header or unique_id.header are either rejected at load time
        // or ignored at runtime, never emitted as framing headers.
        for cfg_line in [
            "options: { send_name_header: Content-Length }",
            "unique_id: { format: \"999\", header: Content-Length }",
        ] {
            let b3 = backend(|_| ok("fine"));
            let yaml3 = format!("sites:\n  a.test:\n    {cfg_line}\n    to: [\"{}\"]\n", b3.addr);
            if uniproxy_config::from_yaml(&yaml3, "t.yaml").is_ok() {
                let p3 = proxy(&yaml3, HttpOptions::default());
                client(move || ask(p3, &["GET / HTTP/1.1\r\nhost: a.test\r\n\r\n"])).await;
                let head3 = &b3.seen.borrow()[0].head;
                assert!(!head3.to_ascii_lowercase().contains("\r\ncontent-length:"), "{cfg_line}: {head3}");
            }
        }

        // 3. Programmatic response HeaderRules cannot inject framing or hop-by-hop fields either.
        let resp = uniproxy_h1::Response {
            version: uniproxy_h1::Version::Http11,
            status: 200,
            reason: b"OK",
            headers: &[],
        };
        let rules = uniproxy_config::model::HeaderRules {
            set: vec![
                ("content-length".into(), "999".into()),
                ("transfer-encoding".into(), "chunked".into()),
                ("connection".into(), "close".into()),
                ("x-ok".into(), "1".into()),
            ],
            remove: Vec::new(),
        };
        let mut emitted = Vec::new();
        uniproxy_http::head::end_to_end(&resp, &[&rules], false, |n, _| {
            emitted.push(String::from_utf8_lossy(n).to_ascii_lowercase());
        });
        assert_eq!(emitted, ["x-ok"]);
    });
}

#[test]
fn checkcache_blocks_a_cacheable_persistence_cookie_inserted_by_the_proxy() {
    rt::block_on(async {
        let b = backend(|_| b"HTTP/1.1 200 OK\r\ncache-control: public, max-age=60\r\ncontent-length: 2\r\n\r\nok".to_vec());
        let without_nocache = format!(
            "sites:\n  a.test:\n    routes:\n      - checkcache: true\n        cookie: {{ name: SRV, mode: insert }}\n        to:\n          - {{ addr: \"{}\", cookie: s1 }}\n",
            b.addr
        );
        let with_nocache = format!(
            "sites:\n  a.test:\n    routes:\n      - checkcache: true\n        cookie: {{ name: SRV, mode: insert, nocache: true }}\n        to:\n          - {{ addr: \"{}\", cookie: s1 }}\n",
            b.addr
        );
        let p_block = proxy(&without_nocache, HttpOptions::default());
        let p_allow = proxy(&with_nocache, HttpOptions::default());
        let (s_block, s_allow) = client(move || (get_host(p_block, "a.test"), get_host(p_allow, "a.test"))).await;
        assert_eq!(s_block, Some(502));
        assert_eq!(s_allow, Some(200));
    });
}

#[test]
fn duplicate_authorization_headers_are_refused() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let yaml = format!("sites:\n  a.test:\n    to: [\"{}\"]\n", b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        let status = client(move || {
            let r = one(
                p,
                b"GET / HTTP/1.1\r\nHost: a.test\r\nAuthorization: Basic YWxpY2U6cHc=\r\nAuthorization: Basic Ym9iOnB3\r\n\r\n",
            )
            .unwrap();
            r.status
        })
        .await;
        assert_eq!(status, 400);
        assert_eq!(b.seen.borrow().len(), 0);
    });
}

#[test]
fn header_rate_limit_counts_every_value_of_a_repeated_header() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let yaml = format!("sites:\n  a.test:\n    rate_limit: 1/h per header:x-api-key\n    to: [\"{}\"]\n", b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        let (first, second, long_first, long_second) = client(move || {
            let r1 = one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Api-Key: dummy-1\r\nX-Api-Key: shared\r\n\r\n").unwrap();
            let r2 = one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Api-Key: dummy-2\r\nX-Api-Key: shared\r\n\r\n").unwrap();
            let long = "k".repeat(2048);
            let req = format!("GET / HTTP/1.1\r\nHost: a.test\r\nX-Api-Key: {long}\r\n\r\n");
            let l1 = one(p, req.as_bytes()).unwrap();
            let l2 = one(p, req.as_bytes()).unwrap();
            (r1.status, r2.status, l1.status, l2.status)
        })
        .await;
        assert_eq!((first, second), (200, 429), "repeated rate-limit header must count every value");
        assert_eq!((long_first, long_second), (200, 429), "long header values still rate-limit consistently");
    });
}

#[test]
fn cache_keys_separate_forwarded_override_headers_and_ignore_hop_by_hop() {
    rt::block_on(async {
        let b = backend(|s| {
            let origin = s
                .head
                .lines()
                .find_map(|l| l.split_once(": ").filter(|(n, _)| n.eq_ignore_ascii_case("origin")).map(|(_, v)| v.to_owned()));
            let ssl = s
                .head
                .lines()
                .find_map(|l| l.split_once(": ").filter(|(n, _)| n.eq_ignore_ascii_case("x-forwarded-ssl")).map(|(_, v)| v.to_owned()));
            let uri = s
                .head
                .lines()
                .find_map(|l| l.split_once(": ").filter(|(n, _)| n.eq_ignore_ascii_case("x-forwarded-uri")).map(|(_, v)| v.to_owned()));
            let body = format!("ssl={}|uri={}|origin={}", ssl.as_deref().unwrap_or(""), uri.as_deref().unwrap_or(""), origin.as_deref().unwrap_or(""));
            let mut resp = "HTTP/1.1 200 OK\r\ncache-control: public, max-age=60\r\nvary: Origin\r\n".to_string();
            if let Some(o) = origin {
                resp.push_str(&format!("access-control-allow-origin: {o}\r\n"));
            }
            resp.push_str(&format!("content-length: {}\r\n\r\n{body}", body.len()));
            resp.into_bytes()
        });
        let yaml = format!("sites:\n  a.test:\n    cache: {{ size: 1m }}\n    to: [\"{}\"]\n", b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        let (r_ssl_on, r_ssl_off, r_uri, r_conn_origin, r_real_origin) = client(move || {
            let r1 = one(p, b"GET /p HTTP/1.1\r\nHost: a.test\r\nX-Forwarded-Ssl: on\r\n\r\n").unwrap();
            let r2 = one(p, b"GET /p HTTP/1.1\r\nHost: a.test\r\nX-Forwarded-Ssl: off\r\n\r\n").unwrap();
            let r3 = one(p, b"GET /p HTTP/1.1\r\nHost: a.test\r\nX-Forwarded-Uri: /other\r\n\r\n").unwrap();
            let r4 = one(p, b"GET /cors HTTP/1.1\r\nHost: a.test\r\nOrigin: https://app.test\r\nConnection: Origin\r\n\r\n").unwrap();
            let r5 = one(p, b"GET /cors HTTP/1.1\r\nHost: a.test\r\nOrigin: https://app.test\r\n\r\n").unwrap();
            (r1, r2, r3, r4, r5)
        })
        .await;
        assert_eq!(r_ssl_on.body, b"ssl=on|uri=|origin=");
        assert_eq!(r_ssl_off.body, b"ssl=off|uri=|origin=");
        assert_eq!(r_uri.body, b"ssl=|uri=/other|origin=");
        assert_eq!(r_conn_origin.header("access-control-allow-origin"), None);
        assert_eq!(r_real_origin.header("access-control-allow-origin").as_deref(), Some("https://app.test"));
    });
}
