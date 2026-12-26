//! HTTP/3 to the proxy, HTTP/1.1 to the servers.

use std::cell::Cell;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::rc::Rc;
use std::sync::{Arc, mpsc};
use std::time::Duration;

use uniproxy_h3::ErrorCode;
use uniproxy_http::HttpOptions;
use uniproxy_quic::{Lost, Settings};
use uniproxy_rt as rt;

use crate::support::front3::front3;
use crate::support::h3c::{Client, until};
use crate::api_more::api;
use crate::https::{https_front, tls_request};
use crate::support::{Backend, admin_of, front, one, backend, counting_backend, log_lines_of, ok, service, site};

fn serve(yaml: &str) -> SocketAddr {
    front3(&service(yaml, HttpOptions::default()), &["a.test", "b.test"], None, Settings::default())
}

/// The proxy in front of `b`, and a client of it.
async fn to(b: &Backend) -> Client {
    Client::connect(serve(&format!("sites:\n{}", site("a.test", b.addr))), "a.test").await
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// A server that answers the first request on each connection by hand.
fn by_hand(serve: impl Fn(TcpStream) + Send + 'static) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && s.read(&mut b).is_ok_and(|n| n > 0) {
                head.push(b[0]);
            }
            serve(s);
        }
    });
    addr
}

#[test]
fn requests_reach_the_server_as_those_of_other_versions_do() {
    rt::block_on(async {
        let b = backend(|_| ok("hello"));
        let c = to(&b).await;
        let first = c.send("GET", "a.test", "/one?x=1", &[("cookie", "a=1"), ("cookie", "b=2")], None);
        let answer = c.read(first).await;
        assert_eq!((answer.status, answer.body.as_slice()), (200, &b"hello"[..]));
        assert_eq!(answer.header("content-length"), Some("5"));
        let head = c.read(c.send("HEAD", "a.test", "/", &[], None)).await;
        assert_eq!((head.status, head.body.len(), head.header("content-length")), (200, 0, Some("5")));
        assert_eq!(c.read(c.send("GET", "nope.test", "/", &[], None)).await.status, 404);
        let seen = b.seen.borrow();
        assert!(seen[0].head.starts_with("GET /one?x=1 HTTP/1.1\r\n"), "{}", seen[0].head);
        for (name, value) in [("host", Some("a.test")), ("cookie", Some("a=1; b=2")), ("x-forwarded-proto", Some("https")), ("x-forwarded-for", Some("127.0.0.1")), ("transfer-encoding", None)] {
            assert_eq!(seen[0].header(name).as_deref(), value, "{name}");
        }
        assert_eq!(b.connections.get(), 1);
    });
}

#[test]
fn bodies_of_any_size_go_both_ways() {
    rt::block_on(async {
        let b = backend(|s| {
            // Without a length, in chunks.
            let mut r = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: x-sum\r\n\r\n".to_vec();
            for piece in s.body.chunks(70_001) {
                r.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
                r.extend_from_slice(piece);
                r.extend_from_slice(b"\r\n");
            }
            r.extend_from_slice(b"0\r\nx-sum: 7\r\n\r\n");
            r
        });
        let c = to(&b).await;
        for len in [0, 1, 1200, 70_000, 3_000_000] {
            let body = pattern(len);
            let known = c.send("POST", "a.test", "/", &[("content-length", &len.to_string())], Some(&body));
            let unknown = c.send("POST", "a.test", "/", &[], Some(&body));
            for id in [known, unknown] {
                let answer = c.read(id).await;
                assert_eq!((answer.status, answer.reset, answer.stopped), (200, None, None));
                assert!(answer.body == body, "{len} bytes came back as {}", answer.body.len());
                assert_eq!(answer.trailers, [("x-sum".to_string(), "7".to_string())]);
                assert_eq!((answer.header("transfer-encoding"), answer.header("connection")), (None, None));
            }
        }
    });
}

/// `limits.http3.send_memory`: with nothing left of it, each connection has a few datagrams, and gets everything.
#[test]
fn answers_arrive_whole_when_the_memory_for_them_is_used_up() {
    rt::block_on(async {
        let b = backend(|_| ok(&"0123456789".repeat(30_000)));
        let svc = service(&format!("sites:\n{}", site("a.test", b.addr)), HttpOptions::default());
        let p = front3(&svc, &["a.test"], None, Settings { send_memory: Some(1), ..Settings::default() });
        let clients = [Client::connect(p, "a.test").await, Client::connect(p, "a.test").await];
        let asked: Vec<_> = clients.iter().flat_map(|c| (0..3).map(move |_| (c, c.send("GET", "a.test", "/", &[], None)))).collect();
        for (c, id) in asked {
            let answer = c.read(id).await;
            assert_eq!((answer.status, answer.body.len(), answer.reset), (200, 300_000, None));
        }
    });
}

#[test]
fn many_requests_at_once_share_a_connection() {
    rt::block_on(async {
        let b = backend(|s| ok(&s.head.split(' ').nth(1).unwrap().repeat(5000)));
        let c = to(&b).await;
        for round in 0..5 {
            let ids: Vec<(u64, String)> =
                (0..100).map(|i| (c.send("GET", "a.test", &format!("/{round}/{i}"), &[], None), format!("/{round}/{i}").repeat(5000))).collect();
            for (id, body) in ids {
                assert!(c.read(id).await.body == body.as_bytes());
            }
        }
    });
}

#[test]
fn an_upload_waits_for_a_server_that_does_not_read() {
    let (go, wait) = mpsc::channel::<()>();
    let (told, got) = mpsc::channel();
    let server = by_hand(move |mut s| {
        wait.recv().unwrap();
        let mut body = vec![0; 20_000_000];
        s.read_exact(&mut body).unwrap();
        told.send(body).unwrap();
        s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").unwrap();
    });
    rt::block_on(async {
        let c = Client::connect(serve(&format!("sites:\n{}", site("a.test", server))), "a.test").await;
        let body = pattern(20_000_000);
        let id = c.send("POST", "a.test", "/", &[("content-length", "20000000")], Some(&body));
        // What is under way fills the windows, the inbox and the buffers of the sockets.
        let left = Cell::new(0);
        until("the pause", || {
            let before = left.replace(c.unsent(id));
            before != 0 && before == left.get() && before < body.len() - 500_000
        })
        .await;
        rt::sleep(Duration::from_millis(300)).await;
        assert!(c.unsent(id) > 5_000_000, "{} bytes are held for the server", body.len() - c.unsent(id));
        // The others go on meanwhile.
        assert_eq!(c.read(c.send("GET", "b.test", "/", &[], None)).await.status, 404);
        go.send(()).unwrap();
        let answer = c.read(id).await;
        assert_eq!((answer.status, answer.stopped), (200, None));
        assert!(got.recv().unwrap() == body);
    });
}

/// Requests that wait for a server have bodies that nobody takes: together no more than one connection
/// may have.
#[test]
fn the_uploads_of_a_connection_share_its_room() {
    const EACH: usize = 60_000; // as much as one request may have waiting
    let (go, wait) = mpsc::channel::<()>();
    let wait = std::sync::Mutex::new(wait);
    let server = by_hand(move |mut s| {
        let mut head = [0; 4096];
        assert!(s.read(&mut head).unwrap() > 0);
        let _ = wait.lock().unwrap().recv();
        s.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        while s.read(&mut head).is_ok_and(|n| n > 0) {}
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: 2\r\n\r\nok");
    });
    rt::block_on(async {
        let yaml = format!("limits: {{ http3: {{ connection_window: 128k }} }}\nsites:\n  a.test:\n    tls: off\n    to: [{{ addr: \"{server}\", max_connections: 1 }}]\n");
        // (The listener has its windows from the configuration as well, but not in this test.)
        let of_listener = Settings { window: 128 * 1024, ..Settings::default() };
        let p = front3(&service(&yaml, HttpOptions::default()), &["a.test"], None, of_listener);
        let c = Client::connect_with(p, "a.test", Settings { send_window: 64 * 1024, ..Settings::default() }).await.unwrap();
        let length = EACH.to_string();
        let ids: Vec<u64> = (0..12).map(|_| c.send("POST", "a.test", "/", &[("content-length", &length)], Some(&pattern(EACH)))).collect();
        rt::sleep(Duration::from_millis(500)).await;
        let sent: usize = ids.iter().map(|id| EACH.saturating_sub(c.unsent(*id))).sum();
        // The first is with the server; of the others there are as much with us and on the way.
        assert!(sent < EACH + 3 * 128 * 1024, "{sent} bytes are held for the server");
        drop(go);
        for id in ids {
            assert_eq!(c.read(id).await.status, 200, "all of them go on when there is room");
        }
    });
}

#[test]
fn a_client_that_does_not_read_holds_up_only_its_own_stream() {
    rt::block_on(async {
        let b = backend(|s| if s.head.starts_with("GET /big") { ok(&"x".repeat(5_000_000)) } else { ok("small") });
        let c = to(&b).await;
        let big = c.head("GET", "a.test", "/big", &[], true);
        c.leave_unread(big);
        for _ in 0..20 {
            assert_eq!(c.read(c.send("GET", "a.test", "/", &[], None)).await.body, b"small");
        }
        c.read_on(big);
        assert_eq!(c.read(big).await.body.len(), 5_000_000);
    });
}

/// The server hears it when the client gives a request up, in either way.
#[test]
fn a_request_ends_when_the_client_does_not_want_it() {
    let (told, hears) = mpsc::channel();
    let server = by_hand(move |mut s| {
        told.send("asked").unwrap();
        assert!(matches!(s.read(&mut [0; 1]), Ok(0) | Err(_)));
        told.send("left").unwrap();
    });
    rt::block_on(async {
        let c = Client::connect(serve(&format!("sites:\n{}", site("a.test", server))), "a.test").await;
        for way in [Client::cancel, Client::stop] {
            let id = c.send("GET", "a.test", "/", &[], None);
            for what in ["asked", "left"] {
                until(what, || hears.try_recv() == Ok(what)).await;
                if what == "asked" {
                    way(&c, id);
                }
            }
        }
        assert!(c.is_open());
    });
}

#[test]
fn an_answer_before_the_end_of_the_upload_arrives_whole() {
    let server = by_hand(|mut s| {
        let body = pattern(200_000);
        s.write_all(b"HTTP/1.1 403 Forbidden\r\nconnection: close\r\ncontent-length: 200000\r\n\r\n").unwrap();
        s.write_all(&body).unwrap();
        // It reads on for a while, so that its answer is not lost with the connection.
        while s.read(&mut [0; 65536]).is_ok_and(|n| n > 0) {}
    });
    rt::block_on(async {
        let c = Client::connect(serve(&format!("sites:\n{}", site("a.test", server))), "a.test").await;
        let id = c.head("POST", "a.test", "/", &[("content-length", "3000000")], false);
        c.data(id, &pattern(100_000), false);
        let answer = c.read(id).await;
        assert_eq!((answer.status, answer.reset), (403, None));
        assert!(answer.body == pattern(200_000));
        until("the word that the rest is not wanted", || c.answer(id).stopped == Some(ErrorCode::H3_NO_ERROR)).await;
    });
}

#[test]
fn an_answer_that_breaks_off_is_no_whole_answer() {
    let server = by_hand(|mut s| s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\npart").unwrap());
    rt::block_on(async {
        let c = Client::connect(serve(&format!("sites:\n{}", site("a.test", server))), "a.test").await;
        let answer = c.read(c.send("GET", "a.test", "/", &[], None)).await;
        assert_eq!((answer.ended, answer.reset), (false, Some(ErrorCode::H3_INTERNAL_ERROR)));
    });
}

#[test]
fn a_stream_is_a_websocket() {
    use base64::Engine as _;
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = l.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 65536];
        while !head.ends_with(b"\r\n\r\n") {
            let n = s.read(&mut b[..1]).unwrap();
            head.extend_from_slice(&b[..n]);
        }
        let head = String::from_utf8(head).unwrap();
        assert!(head.starts_with("GET /ws HTTP/1.1\r\n"), "{head}");
        let key = head.lines().find_map(|l| l.to_ascii_lowercase().starts_with("sec-websocket-key: ").then(|| l[19..].to_string())).unwrap();
        let sum = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes());
        let accept = base64::engine::general_purpose::STANDARD.encode(sum);
        write!(s, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").unwrap();
        while let Ok(n) = s.read(&mut b)
            && n > 0
        {
            s.write_all(&b[..n]).unwrap();
        }
    });
    rt::block_on(async {
        let c = Client::connect(serve(&format!("sites:\n{}", site("a.test", server))), "a.test").await;
        until("the settings of the server", || c.takes_websocket()).await;
        let id = c.head("CONNECT", "a.test", "/ws", &[(":protocol", "websocket"), ("sec-websocket-version", "13")], false);
        let sent = pattern(500_000);
        c.data(id, &sent, false);
        assert!(c.read_part(id, sent.len()).await == sent);
        c.data(id, b"last", true);
        let answer = c.read(id).await;
        assert_eq!((answer.status, answer.reset), (200, None));
        assert!(answer.body.ends_with(b"last"));
        assert_eq!((answer.header("sec-websocket-accept"), answer.header("upgrade")), (None, None));
    });
}

#[test]
fn rules_and_the_log_know_the_version() {
    let (server, _) = counting_backend(Duration::ZERO);
    let rest = format!("    to: [\"{server}\"]\n    http_request:\n      - \"set-var(txn.ver) req.ver\"\n");
    let format = "%HV %[var(txn.ver)] %[fc_http_major] %[ssl_fc] %[ssl_fc_sni] %[ssl_fc_protocol] %[fs.id] %ST";
    let seen = log_lines_of(format, &rest, 2, async |svc, log| {
        let c = Client::connect(front3(&svc, &["a.test"], Some(log), Settings::default()), "a.test").await;
        for _ in 0..2 {
            assert_eq!(c.read(c.send("GET", "a.test", "/", &[], None)).await.status, 200);
        }
    });
    assert_eq!(seen, ["HTTP/3.0 3.0 3 1 a.test TLSv1.3 0 200", "HTTP/3.0 3.0 3 1 a.test TLSv1.3 4 200"]);
}

#[test]
fn the_log_knows_the_way_to_the_client() {
    let (server, _) = counting_backend(Duration::ZERO);
    let seen = log_lines_of("%[fc_rtt(us)] %[fc_lost] %ST %[fc_nb_streams] %[fc_glitches]", &format!("    to: [\"{server}\"]\n"), 1, async |svc, log| {
        let c = Client::connect(front3(&svc, &["a.test"], Some(log), Settings::default()), "a.test").await;
        assert_eq!(c.read(c.send("GET", "a.test", "/", &[], None)).await.status, 200);
    });
    let words: Vec<&str> = seen[0].split(' ').collect();
    assert!(words[0].parse::<u32>().is_ok_and(|us| us > 0) && words[1].parse::<u32>().is_ok(), "{seen:?}");
    assert_eq!(words[2..], ["200", "1", "0"]);
}

#[test]
fn a_site_that_asks_for_client_certificates_is_served_elsewhere() {
    rt::block_on(async {
        let b = backend(|_| ok("secret"));
        for verify in ["optional", "required"] {
            let yaml = format!("sites:\n  a.test:\n    to: [\"{}\"]\n    client_auth: {{ ca: /unused.pem, verify: {verify} }}\n", b.addr);
            let c = Client::connect(serve(&yaml), "a.test").await;
            assert_eq!(c.read(c.send("GET", "a.test", "/", &[], None)).await.status, 421, "{verify}");
        }
        assert!(b.seen.borrow().is_empty());
    });
}

/// A browser asks for HTTP/3 only where it has heard of it.
#[test]
fn answers_over_https_tell_of_http3() {
    const TOLD: Option<&str> = Some("h3=\":8443\"; ma=86400");
    let answers = rt::block_on(async {
        let b = backend(|s| match s.head.split(' ').nth(1).unwrap() {
            "/own" => b"HTTP/1.1 200 OK\r\nAlt-Svc: clear\r\ncontent-length: 2\r\n\r\nok".to_vec(),
            "/kept" => b"HTTP/1.1 200 OK\r\ncache-control: max-age=60\r\ncontent-length: 2\r\n\r\nok".to_vec(),
            _ => ok("ok"),
        });
        let yaml = format!(
            "sites:\n  a.test:\n    to: [\"{0}\"]\n    http: serve\n    cache: {{ size: 1m }}\n  m.test:\n    to: [\"{0}\"]\n    client_auth: {{ ca: /unused.pem, verify: optional }}\n",
            b.addr
        );
        let svc = || Arc::new(Arc::into_inner(service(&yaml, HttpOptions::default())).unwrap().with_http3(8443));
        let names = ["a.test", "m.test"];
        let (https, http, http3) = (https_front(&svc(), &names), front(&svc(), None), front3(&svc(), &names, None, Settings::default()));
        let get = |host: &str, path: &str| format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").into_bytes();
        let mut answers = Vec::new();
        for (host, path) in [("a.test", "/"), ("a.test", "/kept"), ("a.test", "/kept"), ("a.test", "/own"), ("m.test", "/")] {
            let answer = tls_request(https, host, &get(host, path)).await;
            answers.push(told(&String::from_utf8(answer).unwrap()));
        }
        assert_eq!(b.seen.borrow().len(), 4, "one answer came from the cache");
        let plain = crate::support::client(move || one(http, &get("a.test", "/")).unwrap()).await;
        assert_eq!((plain.status, plain.header("alt-svc")), (200, None));
        let c = Client::connect(http3, "a.test").await;
        assert_eq!(c.read(c.send("GET", "a.test", "/", &[], None)).await.header("alt-svc"), None);
        answers
    });
    let answers: Vec<_> = answers.iter().map(Option::as_deref).collect();
    assert_eq!(answers, [TOLD, TOLD, TOLD, Some("clear"), None]);
}

/// The only `alt-svc` field of an answer.
fn told(answer: &str) -> Option<String> {
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    let mut fields = answer.lines().filter_map(|l| l.split_once(": ").filter(|(n, _)| n.eq_ignore_ascii_case("alt-svc")));
    let first = fields.next().map(|(_, v)| v.to_string());
    assert!(fields.next().is_none(), "{answer}");
    first
}

#[test]
fn a_head_that_is_too_large_is_answered() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let c = to(&b).await;
        let large = "x".repeat(70_000);
        let answer = c.read(c.send("GET", "a.test", "/", &[("x-large", &large)], None)).await;
        assert_eq!(answer.status, 431);
        assert_eq!(c.read(c.send("GET", "a.test", "/", &[], None)).await.status, 200, "the connection goes on");
    });
}

/// A server may take longer for its answer than a QUIC connection may be silent.
#[test]
fn a_connection_outlives_a_slow_answer() {
    let server = by_hand(|mut s| {
        std::thread::sleep(Duration::from_millis(2500));
        s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nlate").unwrap();
    });
    rt::block_on(async {
        let idle_timeout = Duration::from_millis(1000);
        let svc = service(&format!("limits: {{ http3: {{ idle_timeout: 1s }} }}\nsites:\n{}", site("a.test", server)), HttpOptions::default());
        let p = front3(&svc, &["a.test"], None, Settings { idle_timeout, ..Settings::default() });
        let c = Client::connect(p, "a.test").await;
        let answer = c.read(c.send("GET", "a.test", "/", &[], None)).await;
        assert_eq!(answer.body, b"late");
        assert_eq!(c.lost().await, Lost::TimedOut, "then it may end");
    });
}

#[test]
fn a_head_that_never_ends_does_not_hold_the_connection() {
    rt::block_on(async {
        let b = backend(|_| ok("hi"));
        let settings = Settings { idle_timeout: Duration::from_secs(60), ..Settings::default() };
        let p = front3(&service(&format!("limits: {{ header_timeout: 500ms }}\nsites:\n{}", site("a.test", b.addr)), HttpOptions::default()), &["a.test"], None, settings.clone());
        let c = Client::connect_with(p, "a.test", settings).await.unwrap();
        c.part_of_a_head();
        assert_eq!(c.lost().await, Lost::Closed(ErrorCode::H3_NO_ERROR.0));
    });
}

/// The end of an answer comes with no bytes of its own, while its head still waits for the client.
#[test]
fn an_answer_ends_when_the_client_takes_its_head_slowly() {
    rt::block_on(async {
        let b = backend(|_| b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n".to_vec());
        let p = front3(&service(&format!("sites:\n{}", site("a.test", b.addr)), HttpOptions::default()), &["a.test"], None, Settings::default());
        let c = Client::connect_with(p, "a.test", Settings { stream_window: 4, ..Settings::default() }).await.unwrap();
        let answer = c.read(c.send("GET", "a.test", "/", &[], None)).await;
        assert_eq!((answer.status, answer.body.len()), (200, 0));
    });
}

#[test]
fn a_client_that_rests_makes_room_for_others() {
    rt::block_on(async {
        let b = backend(|_| ok("hi"));
        let svc = service(&format!("limits: {{ max_connections: 1 }}\nsites:\n{}", site("a.test", b.addr)), HttpOptions::default());
        let p = front3(&svc, &["a.test"], None, Settings::default());
        let first = Client::connect(p, "a.test").await;
        assert_eq!(first.read(first.send("GET", "a.test", "/", &[], None)).await.status, 200);
        let second = Client::connect(p, "a.test").await;
        assert_eq!(second.read(second.send("GET", "a.test", "/", &[], None)).await.status, 200);
        assert_eq!(first.lost().await, Lost::Closed(ErrorCode::H3_NO_ERROR.0));
        assert_eq!(first.goaway(), Some(4), "one request was served, and no other");
        assert_eq!(svc.global().evicted(), 1);
    });
}

#[test]
fn a_connection_is_shown_and_can_be_ended() {
    rt::block_on(async {
        let b = backend(|_| ok("hi"));
        let svc = service(&format!("sites:\n{}", site("a.test", b.addr)), HttpOptions::default());
        let admin = admin_of(&svc, Some("token"));
        let c = Client::connect(front3(&svc, &["a.test"], None, Settings::default()), "a.test").await;
        assert_eq!(c.read(c.send("GET", "a.test", "/", &[], None)).await.status, 200);
        crate::support::client(move || {
            let shown = api(admin, "show sess", Some("token"));
            let line = shown.lines().find(|l| l.ends_with(" requests=1")).unwrap_or_else(|| panic!("{shown}"));
            assert!(line.contains(" src=127.0.0.1:") && line.contains(" be=a.test "), "{line}");
            let id = line.split(' ').next().unwrap().trim_end_matches(':');
            assert_eq!(api(admin, &format!("shutdown session {id}"), Some("token")), "");
        })
        .await;
        assert_eq!(c.lost().await, Lost::Closed(ErrorCode::H3_NO_ERROR.0));
    });
}

#[test]
fn a_graceful_stop_finishes_what_is_under_way() {
    let (go, wait) = mpsc::channel::<()>();
    let server = by_hand(move |mut s| {
        wait.recv().unwrap();
        s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\ndone").unwrap();
    });
    rt::block_on(async {
        let p = serve(&format!("sites:\n{}", site("a.test", server)));
        let c = Rc::new(Client::connect(p, "a.test").await);
        let id = c.send("GET", "a.test", "/", &[], None);
        rt::sleep(Duration::from_millis(100)).await;
        rt::begin_shutdown();
        until("the last word", || c.goaway() == Some(id + 4)).await;
        assert!(c.is_open());
        go.send(()).unwrap();
        assert_eq!(c.read(id).await.body, b"done");
        assert_eq!(c.lost().await, Lost::Closed(ErrorCode::H3_NO_ERROR.0));
        assert!(Client::connect_with(p, "a.test", Settings { handshake_timeout: Duration::from_millis(500), ..Settings::default() }).await.is_err());
    });
}

/// A client gives a request up by a reset, or by saying only that it does not want the answer.
#[test]
fn the_log_has_the_code_that_a_client_gave_up_with() {
    let slow = by_hand(|mut s| {
        s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nfirst").unwrap();
        std::thread::sleep(Duration::from_millis(300));
    });
    let rest = format!("    to: [\"{slow}\"]\n    health: off\n");
    let seen = log_lines_of("%[fs.id] %[fs.aborted] '%[fs.rst_code]' %[bs.aborted]", &rest, 2, async |svc, log| {
        let c = Client::connect(front3(&svc, &["a.test"], Some(log), Settings::default()), "a.test").await;
        for how in [Client::cancel, Client::stop] {
            let id = c.send("GET", "a.test", "/", &[], None);
            assert_eq!(c.read_part(id, 5).await, b"first");
            how(&c, id);
            rt::sleep(Duration::from_millis(50)).await;
        }
    });
    let cancelled = ErrorCode::H3_REQUEST_CANCELLED.0;
    assert_eq!(seen, [format!("0 1 '{cancelled}' 0"), format!("4 1 '{cancelled}' 0")]);
}
