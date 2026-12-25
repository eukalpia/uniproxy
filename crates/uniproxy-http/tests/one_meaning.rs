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

/// A server that says more than it was asked for: the next client must not get that.
#[test]
fn what_a_server_says_unasked_is_nobodys_answer() {
    use std::net::TcpListener;
    use std::time::Duration;
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for (n, mut s) in l.incoming().flatten().enumerate() {
            std::thread::spawn(move || {
                let mut buf = [0; 4096];
                while s.read(&mut buf).is_ok_and(|n| n > 0) {
                    s.write_all(&ok(&n.to_string())).unwrap();
                    std::thread::sleep(Duration::from_millis(30));
                    let _ = s.write_all(&ok("not for you"));
                }
            });
        }
    });
    rt::block_on(async {
        let p = proxy(&format!("sites:\n{}", site("a.test", addr)), HttpOptions::default());
        let bodies = client(move || {
            [(); 3].map(|()| {
                let body = one(p, b"GET / HTTP/1.1\r\nhost: a.test\r\n\r\n").unwrap().body;
                std::thread::sleep(Duration::from_millis(100));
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
