use crate::support;

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

fn opts() -> HttpOptions {
    HttpOptions::default()
}

#[test]
fn get_with_keepalive_reuses_one_backend_connection() {
    rt::block_on(async {
        let b = backend(|_| ok("hello"));
        let p = proxy(&format!("sites:\n{}", site("a.test", b.addr)), opts());
        let resps = client(move || {
            let mut s = connect(p);
            let mut pending = Vec::new();
            (0..5)
                .map(|i| {
                    s.write_all(format!("GET /x{i} HTTP/1.1\r\nHost: a.test\r\n\r\n").as_bytes()).unwrap();
                    read_resp(&mut s, &mut pending, false).unwrap()
                })
                .collect::<Vec<_>>()
        })
        .await;
        assert!(resps.iter().all(|r| r.status == 200 && r.body == b"hello"));
        assert_eq!(b.connections.get(), 1, "backend connection was not reused");
        let seen = b.seen.borrow();
        assert_eq!(seen.len(), 5);
        assert!(seen[0].head.starts_with("GET /x0 HTTP/1.1\r\n"));
        assert_eq!(seen[0].header("host").as_deref(), Some("a.test"));
        assert_eq!(seen[0].header("x-forwarded-for").as_deref(), Some("127.0.0.1"));
        assert_eq!(seen[0].header("x-forwarded-proto").as_deref(), Some("http"));
    });
}

#[test]
fn routes_by_host_and_unknown_host_is_404() {
    rt::block_on(async {
        let a = backend(|_| ok("A"));
        let b = backend(|_| ok("B"));
        let p = proxy(&format!("sites:\n{}{}", site("a.test", a.addr), site("b.test", b.addr)), opts());
        let (ra, rb, rc) = client(move || {
            (
                one(p, b"GET / HTTP/1.1\r\nHost: A.TEST:8080\r\n\r\n").unwrap(),
                one(p, b"GET / HTTP/1.1\r\nHost: b.test\r\n\r\n").unwrap(),
                one(p, b"GET / HTTP/1.1\r\nHost: c.test\r\n\r\n").unwrap(),
            )
        })
        .await;
        assert_eq!(ra.body, b"A");
        assert_eq!(rb.body, b"B");
        assert_eq!(rc.status, 404);
    });
}

#[test]
fn request_bodies_length_and_chunked_arrive_intact() {
    rt::block_on(async {
        let b = backend(|_| ok("got"));
        let p = proxy(&format!("sites:\n{}", site("a.test", b.addr)), opts());
        let big: String = "x".repeat(300_000);
        let big2 = big.clone();
        client(move || {
            let mut s = connect(p);
            let mut pending = Vec::new();
            s.write_all(format!("POST /a HTTP/1.1\r\nHost: a.test\r\nContent-Length: {}\r\n\r\n{big2}", big2.len()).as_bytes())
                .unwrap();
            assert_eq!(read_resp(&mut s, &mut pending, false).unwrap().status, 200);
            s.write_all(b"POST /b HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n")
                .unwrap();
            assert_eq!(read_resp(&mut s, &mut pending, false).unwrap().status, 200);
        })
        .await;
        let seen = b.seen.borrow();
        assert_eq!(seen[0].body.len(), big.len());
        assert_eq!(seen[0].header("content-length").as_deref(), Some("300000"));
        assert_eq!(seen[1].body, b"hello world");
        assert_eq!(seen[1].header("transfer-encoding").as_deref(), Some("chunked"));
    });
}

#[test]
fn chunked_response_is_forwarded() {
    rt::block_on(async {
        let b = backend(|_| b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n".to_vec());
        let p = proxy(&format!("sites:\n{}", site("a.test", b.addr)), opts());
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"abcde");
    });
}

#[test]
fn smuggling_attempts_are_rejected_before_reaching_the_backend() {
    rt::block_on(async {
        let b = backend(|_| ok("no"));
        let p = proxy(&format!("sites:\n{}", site("a.test", b.addr)), opts());
        let statuses = client(move || {
            [
                &b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"[..],
                b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\nabcd",
                b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked, identity\r\n\r\n",
                b"GET / HTTP/1.1\r\nHost: a.test\r\nX: a\r\n b\r\n\r\n",
                b"GET / HTTP/1.1\r\nHost: a.test, b.test\r\n\r\n",
            ]
            .iter()
            .map(|r| one(p, r).map(|x| x.status))
            .collect::<Vec<_>>()
        })
        .await;
        for s in statuses {
            assert!(matches!(s, Some(400) | Some(501)), "{s:?}");
        }
        assert!(b.seen.borrow().is_empty(), "backend was contacted");
    });
}

#[test]
fn hop_by_hop_and_spoofed_forwarding_headers_are_dropped() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let p = proxy(&format!("sites:\n{}", site("a.test", b.addr)), opts());
        client(move || {
            one(
                p,
                b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: keep-alive, X-Secret\r\nX-Secret: 1\r\nKeep-Alive: 5\r\nX-Forwarded-For: 6.6.6.6\r\nTE: trailers\r\nX-Kept: yes\r\n\r\n",
            )
            .unwrap()
        })
        .await;
        let seen = &b.seen.borrow()[0];
        assert_eq!(seen.header("x-secret"), None);
        assert_eq!(seen.header("keep-alive"), None);
        assert_eq!(seen.header("connection"), None);
        assert_eq!(seen.header("te"), None);
        assert_eq!(seen.header("x-forwarded-for").as_deref(), Some("127.0.0.1"));
        assert_eq!(seen.header("x-kept").as_deref(), Some("yes"));
    });
}

#[test]
fn pipelined_requests_are_answered_in_order() {
    rt::block_on(async {
        let b = backend(|s| ok(s.head.split(' ').nth(1).unwrap()));
        let p = proxy(&format!("sites:\n{}", site("a.test", b.addr)), opts());
        let bodies = client(move || {
            let mut s = connect(p);
            s.write_all(b"GET /1 HTTP/1.1\r\nHost: a.test\r\n\r\nGET /2 HTTP/1.1\r\nHost: a.test\r\n\r\nGET /3 HTTP/1.1\r\nHost: a.test\r\n\r\n")
                .unwrap();
            let mut pending = Vec::new();
            (0..3).map(|_| read_resp(&mut s, &mut pending, false).unwrap().body).collect::<Vec<_>>()
        })
        .await;
        assert_eq!(bodies, vec![b"/1".to_vec(), b"/2".to_vec(), b"/3".to_vec()]);
    });
}

#[test]
fn backend_errors_map_to_502_503_504() {
    rt::block_on(async {
        let dead = ([127, 0, 0, 1], 1).into(); // nothing listens there
        let garbage = backend(|_| b"NOT HTTP AT ALL\r\n\r\n".to_vec());
        let silent = support::backend(|_| vec![]); // closes without answering
        let yaml = format!(
            "sites:\n{}{}{}  slow.test:\n    routes:\n      - path: /*\n        to: [\"{}\"]\n        timeouts: {{ request: 200ms }}\n",
            site("dead.test", dead),
            site("garbage.test", garbage.addr),
            site("silent.test", silent.addr),
            slow_backend()
        );
        let p = proxy(&yaml, opts());
        let (d, g, s, t) = client(move || {
            let st = |h: &str| one(p, format!("GET / HTTP/1.1\r\nHost: {h}\r\n\r\n").as_bytes()).map(|r| r.status);
            (st("dead.test"), st("garbage.test"), st("silent.test"), st("slow.test"))
        })
        .await;
        assert_eq!(d, Some(503));
        assert_eq!(g, Some(502));
        assert_eq!(s, Some(502));
        assert_eq!(t, Some(504));
    });
}

/// A backend that accepts and reads but never answers.
fn slow_backend() -> std::net::SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut keep = Vec::new();
        for s in l.incoming().flatten() {
            keep.push(s);
        }
    });
    a
}

#[test]
fn oversized_head_is_431_and_slow_head_is_408() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let p = proxy(&format!("limits: {{ header_timeout: 200ms }}\nsites:\n{}", site("a.test", b.addr)), opts());
        let (big, slow, took) = client(move || {
            let big = one(p, format!("GET / HTTP/1.1\r\nHost: a.test\r\nX: {}\r\n\r\n", "a".repeat(20_000)).as_bytes())
                .map(|r| r.status);
            let t = Instant::now();
            let mut s = connect(p);
            s.write_all(b"GET / HTTP/1.1\r\nHost: a").unwrap();
            let slow = read_resp(&mut s, &mut Vec::new(), false).map(|r| r.status);
            (big, slow, t.elapsed())
        })
        .await;
        assert_eq!(big, Some(431));
        assert_eq!(slow, Some(408));
        assert!(took < Duration::from_secs(2), "{took:?}");
    });
}

#[test]
fn idle_keepalive_client_is_closed_silently() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let p = proxy(&format!("limits: {{ keepalive_timeout: 150ms }}\nsites:\n{}", site("a.test", b.addr)), opts());
        let closed_quietly = client(move || {
            let mut s = connect(p);
            s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            let mut pending = Vec::new();
            read_resp(&mut s, &mut pending, false).unwrap();
            let mut rest = Vec::new();
            s.read_to_end(&mut rest).unwrap();
            rest.is_empty() && pending.is_empty()
        })
        .await;
        assert!(closed_quietly);
    });
}

#[test]
fn redirect_route_answers_without_backend() {
    rt::block_on(async {
        let p = proxy(
            "sites:\n  old.test:\n    routes:\n      - path: /*\n        redirect: { to: \"https://new.test/\", code: 301 }\n",
            opts(),
        );
        let r = client(move || one(p, b"GET /x HTTP/1.1\r\nHost: old.test\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 301);
        assert_eq!(r.header("location").as_deref(), Some("https://new.test/"));
    });
}

#[test]
fn head_response_keeps_content_length_and_has_no_body() {
    rt::block_on(async {
        let b = backend(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n".to_vec());
        let p = proxy(&format!("sites:\n{}", site("a.test", b.addr)), opts());
        let (r, then) = client(move || {
            let mut s = connect(p);
            let mut pending = Vec::new();
            s.write_all(b"HEAD / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            let r = read_resp(&mut s, &mut pending, true).unwrap();
            // The connection is still usable (no stray body bytes).
            s.write_all(b"HEAD / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            let then = read_resp(&mut s, &mut pending, true).unwrap();
            (r, then)
        })
        .await;
        assert_eq!(r.header("content-length").as_deref(), Some("1234"));
        assert!(r.body.is_empty());
        assert_eq!(then.status, 200);
    });
}

#[test]
fn response_without_length_is_read_until_close_and_client_is_closed() {
    rt::block_on(async {
        // A response with no length: the body runs until the server closes.
        let b2 = close_after_backend(b"HTTP/1.1 200 OK\r\n\r\nstreamed-body");
        let p = proxy(&format!("sites:\n{}", site("a.test", b2)), opts());
        let r = client(move || {
            let mut s = connect(p);
            s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            let r = read_resp(&mut s, &mut Vec::new(), false).unwrap();
            let conn = r.header("connection");
            (r.status, r.body, conn)
        })
        .await;
        assert_eq!(r.0, 200);
        assert_eq!(r.1, b"streamed-body");
        assert_eq!(r.2.as_deref(), Some("close"));
    });
}

fn close_after_backend(resp: &'static [u8]) -> std::net::SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let mut b = [0u8; 4096];
            let _ = s.read(&mut b);
            let _ = s.write_all(resp);
        }
    });
    a
}

#[test]
fn websocket_upgrade_pipes_bytes_both_ways() {
    rt::block_on(async {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let ws = l.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut b = [0u8; 4096];
            let n = s.read(&mut b).unwrap();
            let req = String::from_utf8_lossy(&b[..n]).to_lowercase();
            assert!(req.contains("upgrade: websocket"), "{req}");
            assert!(req.contains("connection: upgrade"), "{req}");
            s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").unwrap();
            let n = s.read(&mut b).unwrap();
            s.write_all(&b[..n]).unwrap(); // echo one frame
        });
        let p = proxy(&format!("sites:\n{}", site("a.test", ws)), opts());
        let (status, echo) = client(move || {
            let mut s = connect(p);
            s.write_all(b"GET /ws HTTP/1.1\r\nHost: a.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").unwrap();
            let mut pending = Vec::new();
            let r = read_resp(&mut s, &mut pending, true).unwrap();
            s.write_all(b"frame").unwrap();
            let mut got = [0u8; 5];
            s.read_exact(&mut got).unwrap();
            (r.status, got)
        })
        .await;
        assert_eq!(status, 101);
        assert_eq!(&echo, b"frame");
    });
}

#[test]
fn expect_100_continue_is_relayed() {
    rt::block_on(async {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let be = l.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut b = vec![0u8; 4096];
            let n = s.read(&mut b).unwrap();
            assert!(String::from_utf8_lossy(&b[..n]).to_lowercase().contains("expect: 100-continue"));
            s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").unwrap();
            let mut body = [0u8; 4];
            s.read_exact(&mut body).unwrap();
            assert_eq!(&body, b"data");
            s.write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n").unwrap();
        });
        let p = proxy(&format!("sites:\n{}", site("a.test", be)), opts());
        let (interim, fin) = client(move || {
            let mut s = connect(p);
            s.write_all(b"PUT /f HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n").unwrap();
            let mut pending = Vec::new();
            let interim = read_resp(&mut s, &mut pending, true).unwrap().status;
            s.write_all(b"data").unwrap();
            let fin = read_resp(&mut s, &mut pending, false).unwrap().status;
            (interim, fin)
        })
        .await;
        assert_eq!(interim, 100);
        assert_eq!(fin, 201);
    });
}

#[test]
fn suspicious_paths_are_400() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let p = proxy(&format!("sites:\n{}", site("a.test", b.addr)), opts());
        let st = client(move || {
            ["/a/../admin", "/a/%2e%2e/admin", "/a%2fb", "/a\\b"]
                .iter()
                .map(|path| one(p, format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n\r\n").as_bytes()).map(|r| r.status))
                .collect::<Vec<_>>()
        })
        .await;
        assert!(st.iter().all(|s| *s == Some(400)), "{st:?}");
        assert!(b.seen.borrow().is_empty());
    });
}

#[test]
fn http10_client_gets_connection_close() {
    rt::block_on(async {
        let b = backend(|_| ok("old"));
        let p = proxy(&format!("sites:\n{}", site("a.test", b.addr)), opts());
        let (r, closed_after) = client(move || {
            let mut s = connect(p);
            s.write_all(b"GET / HTTP/1.0\r\nHost: a.test\r\n\r\n").unwrap();
            let r = read_resp(&mut s, &mut Vec::new(), false).unwrap();
            (r, closed(&mut s))
        })
        .await;
        assert_eq!(r.body, b"old");
        assert_eq!(r.header("connection").as_deref(), Some("close"));
        assert!(closed_after);
    });
}

/// Who leaves out the header that he is known by is known by his address, and counts as well. The
/// server gets the path as it came, whatever route it is for.
#[test]
fn a_limit_by_a_header_holds_without_the_header() {
    rt::block_on(async {
        let b = backend(|s| ok(s.head.split(' ').nth(1).unwrap()));
        let yaml = format!("sites:\n  a.test:\n    rate_limit: 2/h per header:x-key\n    routes:\n      - {{ path: /open/*, to: [\"{}\"] }}\n", b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        client(move || {
            let get = |path: &str, key: &str| one(p, format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n{key}\r\n").as_bytes()).unwrap();
            assert_eq!(get("//open/%61;x=1", "").body, b"//open/%61;x=1");
            let of = |key: &str| [0; 3].map(|_| get("/open/", key).status);
            assert_eq!(of(""), [200, 429, 429]);
            assert_eq!(of("x-key: a\r\n"), [200, 200, 429]);
        })
        .await;
    });
}

#[test]
fn rate_limit_answers_429_with_retry_after() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let yaml = format!("sites:\n  a.test:\n    to: [\"{}\"]\n    rate_limit: 3/s per ip\n", b.addr);
        let p = proxy(&yaml, opts());
        let statuses = client(move || {
            let mut s = connect(p);
            let mut pending = Vec::new();
            (0..5)
                .map(|_| {
                    s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
                    let r = read_resp(&mut s, &mut pending, false).unwrap();
                    (r.status, r.header("retry-after"))
                })
                .collect::<Vec<_>>()
        })
        .await;
        assert_eq!(statuses.iter().filter(|(s, _)| *s == 200).count(), 3, "{statuses:?}");
        let denied: Vec<_> = statuses.iter().filter(|(s, _)| *s == 429).collect();
        assert_eq!(denied.len(), 2);
        assert!(denied.iter().all(|(_, ra)| ra.as_deref().is_some_and(|v| v.parse::<u64>().unwrap() >= 1)));
        assert_eq!(b.seen.borrow().len(), 3, "denied requests must not reach the backend");
    });
}

#[test]
fn access_log_records_each_request_and_escapes_paths() {
    let path = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("access-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&path);
    {
        let logger = uniproxy_log::Logger::try_start(uniproxy_log::Sink::File(path.clone()), uniproxy_log::LogOptions::default()).unwrap();
        let handle = logger.handle();
        let written = path.clone();
        rt::block_on(async move {
            let b = backend(|_| ok("x"));
            let cfg = uniproxy_config::from_yaml(&format!("sites:\n{}", site("a.test", b.addr)), "t.yaml").unwrap();
            let svc = uniproxy_http::HttpService::build(&cfg, opts(), |a| match a {
                uniproxy_config::model::Address::Ip(sa) => Ok(*sa),
                o => Err(format!("{o:?}")),
            })
            .unwrap();
            let l = uniproxy_rt::TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let p = l.local_addr().unwrap();
            let w = std::rc::Rc::new(uniproxy_http::Worker::new(std::sync::Arc::new(svc), 0, Some(vec![handle])));
            rt::spawn(uniproxy_http::serve_http(uniproxy_rt::LocalAccept::Own(l), w));
            client(move || {
                one(p, b"GET /ok HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
                one(p, b"GET /missing HTTP/1.1\r\nHost: nope.test\r\n\r\n").unwrap();
                one(p, b"GET /a\"b%0a HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
                let mut c = support::h2c::Client::connect(p);
                let s = c.send("GET", "a.test", "/over-h2", &[], None);
                assert_eq!(c.read(s).status, 200);
            })
            .await;
            logged(&written, 4).await;
        });
    } // logger dropped: flushed and joined
    let text = std::fs::read_to_string(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 4, "{text}");
    assert!(lines[3].contains(" 200 ") && lines[3].contains("/over-h2"), "HTTP/2 requests are logged too: {}", lines[3]);
    assert!(lines[0].contains(" 200 ") && lines[0].contains("/ok") && lines[0].contains("a.test"), "{}", lines[0]);
    assert!(lines[1].contains(" 404 "), "{}", lines[1]);
    assert!(!lines[2].contains("a\"b"), "quote not escaped: {}", lines[2]);
}

#[test]
fn admin_metrics_count_proxied_requests() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let cfg = uniproxy_config::from_yaml(&format!("sites:\n{}", site("a.test", b.addr)), "t.yaml").unwrap();
        let svc = std::sync::Arc::new(
            uniproxy_http::HttpService::build(&cfg, opts(), |a| match a {
                uniproxy_config::model::Address::Ip(sa) => Ok(*sa),
                o => Err(format!("{o:?}")),
            })
            .unwrap(),
        );
        let l = uniproxy_rt::TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let p = l.local_addr().unwrap();
        let w = std::rc::Rc::new(uniproxy_http::Worker::new(svc.clone(), 0, None));
        rt::spawn(uniproxy_http::serve_http(uniproxy_rt::LocalAccept::Own(l), w));
        let admin = admin_of(&svc, None);
        let (metrics, json, missing) = client(move || {
            for _ in 0..3 {
                assert_eq!(one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap().status, 200);
            }
            assert_eq!(one(p, b"GET / HTTP/1.1\r\nHost: nope.test\r\n\r\n").unwrap().status, 404);
            let m = one(admin, b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
            let j = one(admin, b"GET /stats.json HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
            let x = one(admin, b"GET /nope HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
            (String::from_utf8(m.body).unwrap(), String::from_utf8(j.body).unwrap(), x.status)
        })
        .await;
        assert_eq!(missing, 404);
        let line = |name: &str, label: &str| {
            metrics
                .lines()
                .find(|l| l.starts_with(name) && l.contains(label))
                .unwrap_or_else(|| panic!("no {name}{{{label}}} in metrics"))
                .rsplit(' ')
                .next()
                .unwrap()
                .parse::<f64>()
                .unwrap()
        };
        assert_eq!(
            line("haproxy_frontend_http_requests_total", "proxy=\"http\""),
            4.0
        );
        assert_eq!(line("haproxy_backend_http_requests_total", "a.test"), 3.0);
        assert!(json.trim_start().starts_with('{'));
    });
}

#[test]
fn acme_http01_challenge_is_served_before_routing() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let cfg = uniproxy_config::from_yaml(&format!("sites:\n{}", site("a.test", b.addr)), "t.yaml").unwrap();
        let store = uniproxy_acme::ChallengeStore::new();
        store.insert("tok-123_abc", "tok-123_abc.thumb").unwrap();
        let svc = uniproxy_http::HttpService::build(&cfg, opts(), |a| match a {
            uniproxy_config::model::Address::Ip(sa) => Ok(*sa),
            o => Err(format!("{o:?}")),
        })
        .unwrap()
        .with_acme_challenges(store);
        let l = uniproxy_rt::TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let p = l.local_addr().unwrap();
        let w = std::rc::Rc::new(uniproxy_http::Worker::new(std::sync::Arc::new(svc), 0, None));
        rt::spawn(uniproxy_http::serve_http(uniproxy_rt::LocalAccept::Own(l), w));
        let (hit, miss) = client(move || {
            (
                one(p, b"GET /.well-known/acme-challenge/tok-123_abc HTTP/1.1\r\nHost: unknown.example\r\n\r\n").unwrap(),
                one(p, b"GET /.well-known/acme-challenge/other HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap(),
            )
        })
        .await;
        assert_eq!(hit.status, 200);
        assert_eq!(hit.body, b"tok-123_abc.thumb");
        assert_eq!(miss.status, 404);
        assert!(b.seen.borrow().is_empty(), "challenges never reach the backend");
    });
}

fn proxy_with(yaml: &str, f: impl FnOnce(uniproxy_http::HttpService) -> uniproxy_http::HttpService) -> std::net::SocketAddr {
    let cfg = uniproxy_config::from_yaml(yaml, "t.yaml").unwrap();
    let svc = f(uniproxy_http::HttpService::build(&cfg, opts(), |a| match a {
        uniproxy_config::model::Address::Ip(sa) => Ok(*sa),
        o => Err(format!("{o:?}")),
    })
    .unwrap());
    let l = uniproxy_rt::TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let p = l.local_addr().unwrap();
    let w = std::rc::Rc::new(uniproxy_http::Worker::new(std::sync::Arc::new(svc), 0, None));
    rt::spawn(uniproxy_http::serve_http(uniproxy_rt::LocalAccept::Own(l), w));
    p
}

#[test]
fn http_is_redirected_to_https_for_sites_with_tls_unless_serve() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let yaml = format!(
            "sites:\n  secure.com:\n    to: [\"{a}\"]\n  both.com:\n    to: [\"{a}\"]\n    http: serve\n  plain.test:\n    to: [\"{a}\"]\n",
            a = b.addr
        );
        let hosts = vec!["secure.com".to_string(), "both.com".to_string()];
        let p = proxy_with(&yaml, |s| s.with_https(&hosts, 8443));
        let (r1, r2, r3, r4) = client(move || {
            (
                one(p, b"GET /a/b?c=1 HTTP/1.1\r\nHost: secure.com:8080\r\n\r\n").unwrap(),
                one(p, b"GET /.well-known/acme-challenge/x HTTP/1.1\r\nHost: secure.com\r\n\r\n").unwrap(),
                one(p, b"GET / HTTP/1.1\r\nHost: both.com\r\n\r\n").unwrap(),
                one(p, b"GET / HTTP/1.1\r\nHost: plain.test\r\n\r\n").unwrap(),
            )
        })
        .await;
        assert_eq!(r1.status, 308);
        assert_eq!(r1.header("location").as_deref(), Some("https://secure.com:8443/a/b?c=1"));
        assert_eq!(r2.status, 308, "no ACME store configured here, so the challenge path is a normal request");
        assert_eq!(r3.status, 200, "http: serve keeps plain HTTP");
        assert_eq!(r4.status, 200, "site without HTTPS is served");
    });
}

#[test]
fn response_header_rules_from_site_and_route_apply_in_order() {
    rt::block_on(async {
        let b = backend(|_| b"HTTP/1.1 200 OK\r\nServer: nginx\r\nX-Powered-By: php\r\nCache-Control: public\r\nContent-Length: 1\r\n\r\nx".to_vec());
        let yaml = format!(
            "sites:\n  a.test:\n    response_headers: {{ set: {{ strict-transport-security: \"max-age=63072000\", cache-control: private }}, remove: [server] }}\n    routes:\n      - path: /*\n        to: [\"{}\"]\n        response_headers: {{ set: {{ cache-control: no-store }}, remove: [x-powered-by] }}\n",
            b.addr
        );
        let p = proxy_with(&yaml, |s| s);
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(r.header("server"), None);
        assert_eq!(r.header("x-powered-by"), None);
        assert_eq!(r.header("strict-transport-security").as_deref(), Some("max-age=63072000"));
        assert_eq!(r.header("cache-control").as_deref(), Some("no-store"), "route rule wins over site rule");
        assert_eq!(r.head.matches("cache-control").count() + r.head.matches("Cache-Control").count(), 1, "{}", r.head);
        assert_eq!(r.body, b"x");
    });
}

#[test]
fn heads_larger_than_the_small_buffer_still_work_and_keepalive_continues() {
    rt::block_on(async {
        let b = backend(|s| ok(&s.header("x-big").map_or(0, |v| v.len()).to_string()));
        let p = proxy(&format!("sites:\n{}", site("a.test", b.addr)), opts());
        let (r1, r2) = client(move || {
            let mut s = connect(p);
            let mut pending = Vec::new();
            // Over the 2 KiB head buffer, under the 8 KiB per-value limit.
            let big = "v".repeat(6_000);
            s.write_all(format!("GET / HTTP/1.1\r\nHost: a.test\r\nX-Big: {big}\r\n\r\n").as_bytes()).unwrap();
            let r1 = read_resp(&mut s, &mut pending, false).unwrap();
            s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            let r2 = read_resp(&mut s, &mut pending, false).unwrap();
            (r1, r2)
        })
        .await;
        assert_eq!(r1.body, b"6000");
        assert_eq!(r2.body, b"0");
    });
}

/// Backend that records the raw bytes of each connection (for framing checks).
fn raw_backend() -> (std::net::SocketAddr, std::sync::Arc<std::sync::Mutex<Vec<u8>>>) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let s2 = seen.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let seen = s2.clone();
            std::thread::spawn(move || {
                s.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
                let mut b = [0u8; 65536];
                loop {
                    match s.read(&mut b) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            seen.lock().unwrap().extend_from_slice(&b[..n]);
                            if seen.lock().unwrap().ends_with(b"0\r\n\r\n") {
                                let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n");
                            }
                        }
                    }
                }
            });
        }
    });
    (a, seen)
}

#[test]
fn chunked_body_is_reencoded_canonically() {
    rt::block_on(async {
        let (be, seen) = raw_backend();
        let p = proxy(&format!("sites:\n{}", site("a.test", be)), opts());
        let st = client(move || {
            one(p, b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n0005;foo=bar\r\nhello\r\n00A\r\n0123456789\r\n0\r\nX-Trailer: t\r\n\r\n")
                .map(|r| r.status)
        })
        .await;
        assert_eq!(st, Some(200));
        let got = String::from_utf8_lossy(&seen.lock().unwrap()).into_owned();
        let body = &got[got.find("\r\n\r\n").unwrap() + 4..];
        assert_eq!(body, "5\r\nhello\r\na\r\n0123456789\r\n0\r\n\r\n", "no extensions, no leading zeros, no trailers");
    });
}

#[test]
fn bad_chunked_body_in_the_first_read_never_reaches_the_backend() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let p = proxy(&format!("sites:\n{}", site("a.test", b.addr)), opts());
        let st = client(move || {
            one(p, b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFFFFFFFFFF\r\nhello\r\n0\r\n\r\n").map(|r| r.status)
        })
        .await;
        assert_eq!(st, Some(400));
        assert!(b.seen.borrow().is_empty());
        assert_eq!(b.connections.get(), 0, "the backend must not even be connected");
    });
}

#[test]
fn absolute_form_host_mismatch_and_upgrade_with_body_are_rejected() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let p = proxy(&format!("sites:\n{}", site("a.test", b.addr)), opts());
        let st = client(move || {
            [
                &b"GET http://a.test/ HTTP/1.1\r\nHost: evil.test\r\n\r\n"[..],
                b"GET http://a.test:80/ HTTP/1.1\r\nHost: a.test\r\n\r\n",
                b"POST / HTTP/1.1\r\nHost: a.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nContent-Length: 5\r\n\r\nhello",
                b"GET http://a.test/ HTTP/1.1\r\nHost: A.TEST\r\n\r\n",
            ]
            .iter()
            .map(|r| one(p, r).map(|x| x.status))
            .collect::<Vec<_>>()
        })
        .await;
        assert_eq!(st, vec![Some(400), Some(400), Some(400), Some(200)]);
    });
}

#[test]
fn http_connection_limit_holds_excess_clients_until_a_slot_frees() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let cfg_yaml = format!("limits: {{ max_connections: 2 }}\nsites:\n{}", site("a.test", b.addr));
        let p = proxy(&cfg_yaml, opts());
        let (waited, served_after) = client(move || {
            let a = connect(p);
            let mut b2 = connect(p);
            b2.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            assert_eq!(read_resp(&mut b2, &mut Vec::new(), false).unwrap().status, 200, "within the limit");
            // The third client is not refused: it waits (kernel backlog) ...
            let mut c = connect(p);
            c.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
            c.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            let mut tmp = [0u8; 16];
            let waited = matches!(c.read(&mut tmp), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut);
            // ... and is served as soon as a slot frees.
            drop(a);
            c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let served_after = read_resp(&mut c, &mut Vec::new(), false).map(|r| r.status);
            (waited, served_after)
        })
        .await;
        assert!(waited, "over the limit, the client waits instead of being served or closed");
        assert_eq!(served_after, Some(200), "served once a slot freed");
    });
}

#[test]
fn backend_max_connections_queues_requests_and_times_out_with_503() {
    rt::block_on(async {
        let (b, peak) = counting_backend(Duration::from_millis(150));
        let cfg = format!(
            "sites:\n  a.test:\n    to: {{ addr: \"{b}\", max_connections: 1 }}\n    timeouts: {{ queue: 1s }}\n    health: off\n"
        );
        let p = proxy(&cfg, opts());
        let statuses = client(move || {
            let hs: Vec<_> = (0..4)
                .map(|_| std::thread::spawn(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap().status))
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect::<Vec<_>>()
        })
        .await;
        assert_eq!(statuses, vec![200; 4], "queued requests are served in turn");
        assert_eq!(peak.load(std::sync::atomic::Ordering::SeqCst), 1, "backend saw more than max_connections");

        // Queue timeout shorter than the backend: the waiting request gets 503.
        let (b2, _) = counting_backend(Duration::from_millis(400));
        let cfg = format!(
            "sites:\n  a.test:\n    to: {{ addr: \"{b2}\", max_connections: 1 }}\n    timeouts: {{ queue: 50ms }}\n    health: off\n"
        );
        let p = proxy(&cfg, opts());
        let mut statuses = client(move || {
            let first = std::thread::spawn(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap().status);
            std::thread::sleep(Duration::from_millis(50));
            let second = one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap().status;
            vec![first.join().unwrap(), second]
        })
        .await;
        statuses.sort();
        assert_eq!(statuses, vec![200, 503]);
    });
}

#[test]
fn balance_uri_and_header_send_the_same_key_to_the_same_server() {
    rt::block_on(async {
        let bs: Vec<_> = (0..3).map(|i| backend(move |_| ok(&format!("b{i}")))).collect();
        let to: Vec<String> = bs.iter().map(|b| format!("\"{}\"", b.addr)).collect();
        let cfg = format!(
            "sites:\n  a.test:\n    routes:\n      - path: /h/*\n        to: [{t}]\n        balance: \"header:x-tenant\"\n        health: off\n      - to: [{t}]\n        balance: uri\n        health: off\n",
            t = to.join(", ")
        );
        let p = proxy(&cfg, opts());
        let (same, spread, tenant, no_header) = client(move || {
            let get = |path: &str, extra: &str| {
                one(p, format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n{extra}\r\n").as_bytes()).unwrap().body
            };
            let same: Vec<_> = (0..6).map(|i| get(&format!("/img/cat.png?v={i}"), "")).collect();
            let spread: std::collections::HashSet<_> = (0..60).map(|i| get(&format!("/obj/{i}"), "")).collect();
            let tenant: Vec<_> = (0..6).map(|i| get(&format!("/h/{i}"), "X-Tenant: acme\r\n")).collect();
            let no_header: std::collections::HashSet<_> = (0..6).map(|i| get(&format!("/h/{i}"), "")).collect();
            (same, spread, tenant, no_header)
        })
        .await;
        assert!(same.windows(2).all(|w| w[0] == w[1]), "the query is not part of the uri key: {same:?}");
        assert_eq!(spread.len(), 3, "different paths use every server");
        assert!(tenant.windows(2).all(|w| w[0] == w[1]), "same header value, same server");
        assert!(no_header.len() > 1, "without the header: round-robin");
    });
}

#[test]
fn access_log_in_haproxy_httplog_and_custom_formats() {
    let path = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("access-hl-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let backend_addr;
    {
        let logger = uniproxy_log::Logger::try_start(uniproxy_log::Sink::File(path.clone()), uniproxy_log::LogOptions::default()).unwrap();
        let handle = logger.handle();
        let (h1, h2) = (handle, logger.handle());
        let written = path.clone();
        backend_addr = rt::block_on(async move {
            let b = backend(|_| ok("hello"));
            let mk = |format: &str, h: uniproxy_log::LogHandle| {
                let cfg = uniproxy_config::from_yaml(
                    &format!("log: {{ format: {format} }}\nsites:\n  a.test:\n    to: [\"{}\"]\n", b.addr),
                    "t.yaml",
                )
                .unwrap();
                let svc = uniproxy_http::HttpService::build(&cfg, opts(), |a| match a {
                    uniproxy_config::model::Address::Ip(sa) => Ok(*sa),
                    o => Err(format!("{o:?}")),
                })
                .unwrap();
                let l = uniproxy_rt::TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
                let p = l.local_addr().unwrap();
                let w = std::rc::Rc::new(uniproxy_http::Worker::new(std::sync::Arc::new(svc), 0, Some(vec![h])));
                rt::spawn(uniproxy_http::serve_http(uniproxy_rt::LocalAccept::Own(l), w));
                p
            };
            let p1 = mk("httplog", h1);
            let p2 = mk("\"%ci %HM %HU %HV %ST %B %b %[src] %{+Q}r\"", h2);
            client(move || {
                one(p1, b"GET /x?y=1 HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
                one(p2, b"GET /a%0d%0a HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            })
            .await;
            logged(&written, 2).await;
            b.addr
        });
    }
    let text = std::fs::read_to_string(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    // httplog: "%ci:%cp [%tr] %ft %b/%s %TR/%Tw/%Tc/%Tr/%Ta %ST %B ... %{+Q}r"
    let l = lines.iter().find(|l| l.contains("\"GET /x?y=1 HTTP/1.1\"")).expect("httplog line");
    assert!(l.starts_with("127.0.0.1:"), "{l}");
    assert!(l.contains(" http a.test/"), "{l}");
    assert!(l.contains(&format!("/{backend_addr} ")), "server name: {l}");
    assert!(l.contains(" 200 "), "{l}");
    let custom = lines.iter().find(|l| !l.contains("[")).expect("custom line");
    assert_eq!(custom, &"127.0.0.1 GET /a%0d%0a HTTP/1.1 200 43 a.test 127.0.0.1 \"GET /a%0d%0a HTTP/1.1\"");
}

#[test]
fn bad_log_format_is_a_config_error() {
    let cfg = uniproxy_config::from_yaml("log: { format: \"%[nosuchfetch]\" }\nsites:\n  a.test:\n    to: [\"127.0.0.1:1\"]\n", "t.yaml").unwrap();
    let e = uniproxy_http::HttpService::build(&cfg, opts(), |a| match a {
        uniproxy_config::model::Address::Ip(sa) => Ok(*sa),
        o => Err(format!("{o:?}")),
    })
    .err()
    .expect("accepted");
    assert!(e.contains("log.format"), "{e}");
}

#[test]
fn runtime_api_shows_state_and_changes_servers_only_with_the_token() {
    rt::block_on(async {
        let a = backend(|_| ok("A"));
        let b = backend(|_| ok("B"));
        let token = "0123456789abcdef0123456789abcdef";
        let cfg = uniproxy_config::from_yaml(
            &format!("api: {{ token: \"{token}\" }}\nsites:\n  a.test:\n    to: [\"{}\", \"{}\"]\n    health: off\n", a.addr, b.addr),
            "t.yaml",
        )
        .unwrap();
        let svc = std::sync::Arc::new(
            uniproxy_http::HttpService::build(&cfg, opts(), |x| match x {
                uniproxy_config::model::Address::Ip(sa) => Ok(*sa),
                o => Err(format!("{o:?}")),
            })
            .unwrap(),
        );
        let l = uniproxy_rt::TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let p = l.local_addr().unwrap();
        rt::spawn(uniproxy_http::serve_http(uniproxy_rt::LocalAccept::Own(l), std::rc::Rc::new(uniproxy_http::Worker::new(svc.clone(), 0, None))));
        let admin = admin_of(&svc, Some(token));
        let server_a = format!("a.test/{}", a.addr);
        let r = client(move || {
            let api = |cmd: &str, tok: Option<&str>| {
                let auth = tok.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
                let req = format!("POST /api HTTP/1.1\r\nHost: localhost\r\n{auth}Content-Length: {}\r\n\r\n{cmd}", cmd.len());
                String::from_utf8(one(admin, req.as_bytes()).unwrap().body).unwrap()
            };
            let info = api("show info", None);
            let stat = api("show stat", None);
            let state = api("show servers state", None);
            let denied = api(&format!("disable server {server_a}"), None);
            let wrong = api(&format!("disable server {server_a}"), Some("not-the-token-at-all-xxxxxxxx"));
            let done = api(&format!("disable server {server_a}"), Some(token));
            let bodies: std::collections::HashSet<Vec<u8>> =
                (0..6).map(|_| one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap().body).collect();
            let after = api("show servers state", None);
            let enabled = api(&format!("enable server {server_a}; set weight {server_a} 50%"), Some(token));
            let weight = api(&format!("get weight {server_a}"), None);
            (info, stat, state, denied, wrong, done, bodies, after, enabled, weight)
        })
        .await;
        let (info, stat, state, denied, wrong, done, bodies, after, enabled, weight) = r;
        assert!(info.contains("Name: UniProxy"), "{info}");
        assert!(stat.starts_with("# pxname,svname,"), "{stat}");
        assert!(stat.contains("a.test,BACKEND,"), "{stat}");
        assert!(state.starts_with("1\n"), "version line: {state}");
        assert!(denied.contains("Permission denied"), "{denied}");
        assert!(wrong.contains("Permission denied"), "{wrong}");
        assert!(!done.contains("denied"), "{done}");
        assert_eq!(bodies, std::collections::HashSet::from([b"B".to_vec()]), "disabled server got traffic");
        assert!(after.lines().any(|l| l.contains(&a.addr.to_string()) && l.split(' ').nth(6) == Some("1")), "admin state maint: {after}");
        assert!(!enabled.contains("denied"), "{enabled}");
        assert!(weight.starts_with("0 (initial 1)") || weight.starts_with("1 (initial 1)") , "50% of 1: {weight}");
    });
}

/// `listen.http.max_connections`: the limit of one listener, below that of the process.
#[test]
fn a_listener_with_a_limit_of_its_own_makes_the_next_client_wait() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let cfg_yaml = format!("listen:\n  http: {{ address: \":80\", max_connections: 1 }}\nsites:\n{}", site("a.test", b.addr));
        let p = proxy(&cfg_yaml, opts());
        let (waited, served_after) = client(move || {
            let mut a = connect(p);
            a.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            assert_eq!(read_resp(&mut a, &mut Vec::new(), false).unwrap().status, 200);
            let mut c = connect(p);
            c.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
            c.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            let waited = c.read(&mut [0u8; 16]).is_err();
            drop(a);
            c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            (waited, read_resp(&mut c, &mut Vec::new(), false).map(|r| r.status))
        })
        .await;
        assert!(waited, "over the limit of the listener the client waits");
        assert_eq!(served_after, Some(200));
    });
}
