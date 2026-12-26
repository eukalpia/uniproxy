//! `mirror`: other servers get copies of the requests, and the client never notices.

use std::cell::Cell;
use std::io::Write;
use std::net::{SocketAddr, TcpListener as StdListener};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::support::front3::front3;
use crate::support::h2s::h2_backend;
use crate::support::h3c::until;
use crate::support::{Backend, backend, client, connect, front, h2c, h3c, ok, one, read_resp, service};
use uniproxy_h2conn::Event;
use uniproxy_http::{HttpOptions, HttpService};
use uniproxy_quic::Settings;
use uniproxy_rt as rt;

/// A site `a.test` to `app` whose requests are copied as `mirror` says.
fn yaml(app: &Backend, mirror: &str) -> String {
    format!("sites:\n  a.test:\n    to: [\"{}\"]\n    mirror: {{ {mirror} }}\n", app.addr)
}

fn start(yaml: &str) -> (Arc<HttpService>, SocketAddr) {
    let svc = service(yaml, HttpOptions::default());
    let p = front(&svc, None);
    (svc, p)
}

fn to(mirror: &Backend, more: &str) -> String {
    format!("to: [\"{}\"]{more}", mirror.addr)
}

/// Sent, failed and dropped copies of the first route with a mirror.
fn ended(svc: &HttpService) -> [u64; 3] {
    svc.mirrors()[0].1
}

async fn all_ended(svc: &HttpService, n: u64) {
    until(&format!("{n} copies"), || ended(svc).iter().sum::<u64>() >= n).await;
}

fn get(path: &str, fields: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nhost: a.test\r\n{fields}\r\n").into_bytes()
}

fn post(path: &str, body: &[u8]) -> Vec<u8> {
    [format!("POST {path} HTTP/1.1\r\nhost: a.test\r\ncontent-length: {}\r\n\r\n", body.len()).as_bytes(), body].concat()
}

fn post_chunked(path: &str, body: &[u8], size: usize) -> Vec<u8> {
    let mut out = format!("POST {path} HTTP/1.1\r\nhost: a.test\r\ntransfer-encoding: chunked\r\n\r\n").into_bytes();
    for piece in body.chunks(size) {
        out.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
        out.extend_from_slice(piece);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

fn text(n: usize) -> Vec<u8> {
    (0..n).map(|i| b'a' + (i * 7 % 26) as u8).collect()
}

/// The stream whose request has come to its end.
fn whole(ev: Option<&Event>) -> Option<u32> {
    match ev? {
        Event::Request { stream, end_stream: true, .. }
        | Event::Data { stream, end_stream: true, .. }
        | Event::Trailers { stream, .. } => Some(*stream),
        _ => None,
    }
}

/// `n` requests one after the other on one connection, which have to be answered as if there was no mirror.
fn undisturbed(p: SocketAddr, n: usize) -> Duration {
    let (mut s, mut rest, began) = (connect(p), Vec::new(), Instant::now());
    for i in 0..n {
        s.write_all(&if i % 2 == 0 { get("/", "") } else { post("/", b"body") }).unwrap();
        let r = read_resp(&mut s, &mut rest, false).unwrap();
        assert_eq!((r.status, r.body.as_slice(), r.header("connection")), (200, &b"app"[..], None), "request {i}");
    }
    assert!(rest.is_empty());
    began.elapsed()
}

#[test]
fn the_mirror_gets_what_the_server_gets() {
    rt::block_on(async {
        let (app, mirror) = (backend(|_| ok("app")), backend(|_| ok("nobody reads this")));
        let (svc, p) = start(&yaml(&app, &to(&mirror, "")));
        let requests = [
            get("/a%20b?q=1", "cookie: s=1\r\nauthorization: Basic x\r\nx-mirrored: 7\r\nX-Mirrored: 8\r\n"),
            post("/small", &text(500)),
            post_chunked("/chunks", &text(5000), 700),
            // These are still on their way when the server is asked.
            post("/large", &text(60_000)),
            post_chunked("/large-chunks", &text(60_000), 900),
            b"PUT /empty HTTP/1.1\r\nhost: a.test\r\ncontent-length: 0\r\n\r\n".to_vec(),
        ];
        let n = requests.len();
        let answers = client(move || requests.iter().map(|r| one(p, r).unwrap()).map(|r| (r.status, r.body)).collect::<Vec<_>>()).await;
        assert_eq!(answers, vec![(200, b"app".to_vec()); n]);
        all_ended(&svc, n as u64).await;
        assert_eq!(ended(&svc), [n as u64, 0, 0]);

        let (seen, copies) = (app.seen.borrow(), mirror.seen.borrow());
        for original in seen.iter() {
            assert!(original.header("x-mirrored").is_none(), "{}", original.head);
            let line = original.head.lines().next().unwrap();
            let copy = copies.iter().find(|c| c.head.starts_with(line)).unwrap_or_else(|| panic!("no copy of {line}"));
            assert_eq!(copy.head.replace("x-mirrored: 1\r\n", ""), original.head);
            assert_eq!((copy.header("x-mirrored").as_deref(), copy.head.matches("irrored").count()), (Some("1"), 1));
            assert!(copy.body == original.body, "the body of {line}");
        }
        assert_eq!((seen.len(), copies.len()), (n, n));
        assert_eq!(copies.iter().filter(|c| c.body.len() == 60_000).count(), 2);
    });
}

#[test]
fn a_mirror_that_is_dead_silent_slow_or_wrong_changes_nothing() {
    rt::block_on(async {
        type Answer = fn() -> Vec<u8>;
        let answers: [(&str, Answer); 6] = [
            ("closes", Vec::new),
            ("no HTTP", || b"SSH-2.0-x\r\n\r\n".to_vec()),
            ("cut", || b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\nconnection: close\r\n\r\nshort".to_vec()),
            ("bad chunks", || b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\nzz\r\n".to_vec()),
            ("a switch", || b"HTTP/1.1 101 Switching Protocols\r\nupgrade: x\r\nconnection: upgrade\r\n\r\n".to_vec()),
            ("an endless head", || [b"HTTP/1.1 200 OK\r\nx: ".to_vec(), vec![b'x'; 200_000]].concat()),
        ];
        for (what, answer) in answers {
            let (app, mirror) = (backend(|_| ok("app")), backend(move |_| answer()));
            let (svc, p) = start(&yaml(&app, &to(&mirror, "")));
            let took = client(move || undisturbed(p, 20)).await;
            assert!(took < Duration::from_secs(1), "{what}: {took:?}");
            // (Some are never sent: a server that fails so often is taken for dead, and that is a failure too.)
            all_ended(&svc, 20).await;
            assert_eq!(ended(&svc), [0, 20, 0], "{what}");
            assert_eq!((app.seen.borrow().len(), app.connections.get()), (20, 1), "{what}");
        }
        // Nobody is there, one takes connections and says nothing, and one does not even take the bytes.
        // (Not a port that was free a moment ago: another test may have it by now.)
        let gone = SocketAddr::from(([127, 0, 0, 1], 1));
        let silent = StdListener::bind("127.0.0.1:0").unwrap();
        for addr in [gone, silent.local_addr().unwrap()] {
            let app = backend(|_| ok("app"));
            let (svc, p) = start(&yaml(&app, &format!("to: [\"{addr}\"], timeout: 1500ms, max_body: 4m")));
            let took = client(move || {
                let took = undisturbed(p, 20);
                let (began, large) = (Instant::now(), post("/large", &text(3_000_000)));
                assert_eq!(one(p, &large).unwrap().status, 200);
                took + began.elapsed()
            })
            .await;
            assert!(took < Duration::from_millis(1400), "{took:?}");
            all_ended(&svc, 21).await;
            assert_eq!(ended(&svc), [0, 21, 0]);
        }
    });
}

/// A body that is opened on its way, and an application that is told of the request in parameters: the mirror
/// gets the same request over HTTP.
#[test]
fn a_body_that_is_opened_is_copied_as_the_server_gets_it() {
    rt::block_on(async {
        let (app, mirror) = (backend(|_| ok("app")), backend(|_| ok("")));
        let (svc, p) = start(&format!("{}    decompress: {{ request: auto }}\n", yaml(&app, &to(&mirror, ", max_body: 1m"))));
        let php = crate::support::fcgi::app(|_| crate::support::fcgi::answer("Content-Type: text/plain\r\n\r\napp"));
        let (php_svc, php_p) = start(&format!("sites:\n  a.test:\n    to: [\"{}\"]\n    fastcgi: {{ docroot: /srv }}\n    mirror: {{ {} }}\n", php.addr, to(&mirror, ", max_body: 1m")));
        client(move || {
            for n in [100, 400_000] {
                let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::none());
                e.write_all(&text(n)).unwrap();
                let packed = e.finish().unwrap();
                let head = format!("POST /{n} HTTP/1.1\r\nhost: a.test\r\ncontent-encoding: gzip\r\ncontent-length: {}\r\n\r\n", packed.len());
                assert_eq!(one(p, &[head.as_bytes(), &packed].concat()).unwrap().status, 200);
                assert_eq!(one(php_p, &post(&format!("/php/{n}"), &text(n))).unwrap().body, b"app");
            }
        })
        .await;
        for svc in [svc, php_svc] {
            all_ended(&svc, 2).await;
            assert_eq!(ended(&svc), [2, 0, 0]);
        }
        let copies = mirror.seen.borrow();
        assert_eq!(copies.len(), 4);
        for n in [100, 400_000] {
            for path in [format!("/{n} "), format!("/php/{n} ")] {
                let copy = copies.iter().find(|c| c.head.starts_with(&format!("POST {path}"))).unwrap();
                assert!(copy.body == text(n) && copy.header("content-encoding").is_none(), "{path}: {}", copy.head);
            }
        }
    });
}

/// What the mirror says is read to its end, however long, and goes nowhere.
#[test]
fn a_large_answer_of_the_mirror_is_thrown_away() {
    rt::block_on(async {
        let app = backend(|_| ok("app"));
        let mirror = backend(|_| [b"HTTP/1.1 500 Oops\r\nset-cookie: a=b\r\ncontent-length: 3000000\r\n\r\n".to_vec(), vec![b'x'; 3_000_000]].concat());
        let (svc, p) = start(&yaml(&app, &to(&mirror, "")));
        client(move || undisturbed(p, 4)).await;
        all_ended(&svc, 4).await;
        assert_eq!(ended(&svc), [4, 0, 0], "an answer is an answer, whatever it says");
    });
}

#[test]
fn a_larger_request_goes_without_a_copy() {
    rt::block_on(async {
        for chunked in [false, true] {
            let (app, mirror) = (backend(|_| ok("app")), backend(|_| ok("")));
            let (svc, p) = start(&yaml(&app, &to(&mirror, ", max_body: 20k")));
            let sizes = [100, 20_000, 20_481, 300_000, 3_000_000, 50];
            let statuses = client(move || sizes.map(|n| one(p, &if chunked { post_chunked("/", &text(n), 50_000) } else { post("/", &text(n)) }).unwrap().status)).await;
            assert_eq!(statuses, [200; 6]);
            all_ended(&svc, 6).await;
            assert_eq!(ended(&svc), [3, 0, 3], "chunked: {chunked}");
            assert_eq!(app.seen.borrow().iter().map(|s| s.body.len()).collect::<Vec<_>>(), sizes);
            let mut copies: Vec<usize> = mirror.seen.borrow().iter().map(|s| s.body.len()).collect();
            copies.sort_unstable();
            assert_eq!(copies, [50, 100, 20_000]);
        }
    });
}

#[test]
fn a_copy_without_a_body_says_so() {
    rt::block_on(async {
        let (app, mirror) = (backend(|_| ok("app")), backend(|_| ok("")));
        let (svc, p) = start(&yaml(&app, &to(&mirror, ", body: false, max_body: 1k")));
        client(move || {
            for request in [post("/", &text(100)), post("/", &text(200_000)), post_chunked("/", &text(200_000), 999), get("/", "")] {
                assert_eq!(one(p, &request).unwrap().status, 200);
            }
        })
        .await;
        all_ended(&svc, 4).await;
        assert_eq!(ended(&svc), [4, 0, 0]);
        let copies = mirror.seen.borrow();
        assert!(copies.iter().all(|c| c.body.is_empty() && c.header("transfer-encoding").is_none()));
        let lengths: Vec<_> = copies.iter().map(|c| (c.head.starts_with("POST"), c.header("content-length"))).collect();
        assert_eq!(lengths.iter().filter(|l| **l == (true, Some("0".into()))).count(), 3, "{lengths:?}");
        assert!(lengths.contains(&(false, None)), "{lengths:?}");
    });
}

/// Copies wait for a mirror that says nothing: only so many of them, and not one request.
#[test]
fn there_are_never_more_copies_than_the_limit_says() {
    rt::block_on(async {
        let (app, silent) = (backend(|_| ok("app")), StdListener::bind("127.0.0.1:0").unwrap());
        let (svc, p) = start(&yaml(&app, &format!("to: [\"{}\"], timeout: 2s, max_copies: 5", silent.local_addr().unwrap())));
        let took = client(move || undisturbed(p, 50)).await;
        assert!(took < Duration::from_secs(1), "{took:?}");
        assert_eq!(ended(&svc), [0, 0, 45]);
        all_ended(&svc, 50).await;
        assert_eq!(ended(&svc), [0, 5, 45]);
        // Their places are free again.
        client(move || undisturbed(p, 5)).await;
        all_ended(&svc, 55).await;
        assert_eq!(ended(&svc), [0, 10, 45]);
    });
}

/// The limit on copies is not for those who send much to a mirror that keeps up.
#[test]
fn heavy_use_gets_every_copy() {
    rt::block_on(async {
        let (app, mirror) = (backend(|_| ok("app")), backend(|_| ok("")));
        let (svc, p) = start(&yaml(&app, &to(&mirror, "")));
        client(move || {
            let clients: Vec<_> = (0..20).map(|_| std::thread::spawn(move || undisturbed(p, 200))).collect();
            clients.into_iter().for_each(|c| _ = c.join().unwrap());
        })
        .await;
        all_ended(&svc, 4000).await;
        assert_eq!((ended(&svc), mirror.seen.borrow().len()), ([4000, 0, 0], 4000));
        assert!(mirror.connections.get() < 100, "the connections to the mirror are used again: {}", mirror.connections.get());
    });
}

#[test]
fn a_share_of_the_requests_is_copied() {
    rt::block_on(async {
        let (app, mirror) = (backend(|_| ok("app")), backend(|_| ok("")));
        let (svc, p) = start(&yaml(&app, &to(&mirror, ", sample: 20%")));
        client(move || undisturbed(p, 2000)).await;
        rt::sleep(Duration::from_millis(50)).await;
        let [sent, failed, dropped] = ended(&svc);
        assert!((280..=520).contains(&sent), "{sent} of 2000");
        assert_eq!((failed, dropped, mirror.seen.borrow().len() as u64), (0, 0, sent));
    });
}

#[test]
fn clients_of_http2_and_http3_and_servers_of_http2_have_copies_too() {
    rt::block_on(async {
        let app = backend(|_| ok("app"));
        let mirror = h2_backend(|c, e| {
            if let Some(id) = whole(e) {
                c.answer(id, b"nobody");
            }
        });
        let yaml = yaml(&app, &format!("to: \"h2c://{}\"", mirror.addr));
        let (svc, p) = start(&yaml);
        let bodies = [None, Some(text(300)), Some(text(50_000)), Some(text(200_000))];
        let of_http2 = bodies.clone();
        client(move || {
            let mut c = h2c::Client::connect(p);
            for body in &of_http2 {
                let id = c.send(if body.is_some() { "POST" } else { "GET" }, "a.test", "/2", &[], body.as_deref());
                assert_eq!(c.read(id).status, 200);
            }
        })
        .await;
        let svc3 = service(&yaml, HttpOptions::default());
        let front = front3(&svc3, &["a.test"], None, Settings::default());
        let c = h3c::Client::connect(front, "a.test").await;
        for body in &bodies {
            let id = c.send(if body.is_some() { "POST" } else { "GET" }, "a.test", "/3", &[], body.as_deref());
            assert_eq!(c.read(id).await.status, 200);
        }
        for svc in [svc, svc3] {
            all_ended(&svc, 4).await;
            assert_eq!(ended(&svc), [3, 0, 1], "the largest is too large");
        }
        assert_eq!(app.seen.borrow().len(), 8);
        for path in ["/2", "/3"] {
            let copies = mirror.seen.borrow();
            let of_path: Vec<_> = copies.iter().filter(|s| s.header(":path") == Some(path)).collect();
            assert!(of_path.iter().all(|s| s.header("x-mirrored") == Some("1") && s.ended));
            let mut bodies: Vec<usize> = of_path.iter().map(|s| s.body.len()).collect();
            bodies.sort_unstable();
            assert_eq!(bodies, [0, 300, 50_000], "{path}");
            assert!(of_path.iter().all(|s| s.body == text(s.body.len())));
        }
    });
}

/// Two routes that copy to each other, and the questions of `forward_auth`: there is no copy of a copy, nor
/// of what the proxy asks by itself.
#[test]
fn there_is_no_copy_of_a_copy() {
    rt::block_on(async {
        let (a, b) = (backend(|_| ok("app")), backend(|_| ok("app")));
        let yaml = format!(
            "sites:\n  a.test:\n    routes:\n\
             \x20     - {{ name: a, path: /a, to: [\"{}\"], mirror: {{ route: b }}, forward_auth: {{ route: b }} }}\n\
             \x20     - {{ name: b, path: /b, to: [\"{}\"], mirror: {{ route: a }} }}\n",
            a.addr, b.addr
        );
        let (svc, p) = start(&yaml);
        client(move || assert_eq!((one(p, &get("/a", "")).unwrap().status, one(p, &get("/b", "")).unwrap().status), (200, 200))).await;
        until("the copies", || svc.mirrors().iter().all(|(_, n)| *n == [1, 0, 0])).await;
        rt::sleep(Duration::from_millis(50)).await;
        assert_eq!(svc.mirrors(), [("a".to_owned(), [1, 0, 0]), ("b".to_owned(), [1, 0, 0])]);
        let lines = |of: &Backend| of.seen.borrow().iter().map(|s| (s.head.lines().next().unwrap().to_owned(), s.header("x-mirrored").is_some())).collect::<Vec<_>>();
        let line = |l: &str, copy| (format!("GET {l} HTTP/1.1"), copy);
        assert_eq!(lines(&a), [line("/a", false), line("/b", true)]);
        let at_b = lines(&b);
        assert_eq!(at_b.len(), 3, "{at_b:?}");
        assert!([line("/", false), line("/a", true), line("/b", false)].iter().all(|l| at_b.contains(l)), "{at_b:?}");
    });
}

/// Only what goes to a server is copied, once, and only when all of it has come.
#[test]
fn what_no_server_gets_the_mirror_does_not_get_either() {
    rt::block_on(async {
        let failures = Rc::new(Cell::new(0));
        let app = backend(move |seen| {
            let first = seen.head.starts_with("GET /again ") && failures.replace(failures.get() + 1) == 0;
            if first { b"HTTP/1.1 503 Busy\r\ncontent-length: 0\r\n\r\n".to_vec() } else { b"HTTP/1.1 200 OK\r\ncache-control: max-age=60\r\ncontent-length: 3\r\n\r\napp".to_vec() }
        });
        let mirror = backend(|_| ok(""));
        let yaml = format!(
            "sites:\n  a.test:\n    cache: {{ size: 4m }}\n    retry_on: \"503\"\n    http_request: [\"deny if {{ path /denied }}\"]\n    to: [\"{}\"]\n    mirror: {{ to: [\"{}\"] }}\n",
            app.addr, mirror.addr
        );
        let (svc, p) = start(&yaml);
        client(move || {
            assert_eq!(one(p, &get("/denied", "")).unwrap().status, 403);
            for _ in 0..3 {
                assert_eq!(one(p, &get("/cached", "")).unwrap().status, 200);
            }
            assert_eq!(one(p, &get("/again", "")).unwrap().status, 200, "after a retry");
            // Another protocol is not spoken with a mirror.
            assert_eq!(one(p, &get("/ws", "connection: upgrade\r\nupgrade: websocket\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\nsec-websocket-version: 13\r\n")).unwrap().status, 200);
            // Who leaves in the middle of a body has not sent a request.
            let mut s = connect(p);
            s.write_all(&post("/cut", &text(40_000))[..30_000]).unwrap();
            std::thread::sleep(Duration::from_millis(100));
        })
        .await;
        all_ended(&svc, 3).await;
        rt::sleep(Duration::from_millis(50)).await;
        assert_eq!(ended(&svc), [2, 0, 1]);
        let mut copies: Vec<String> = mirror.seen.borrow().iter().map(|s| s.head.split(' ').nth(1).unwrap().to_owned()).collect();
        copies.sort();
        assert_eq!(copies, ["/again", "/cached"]);
    });
}

/// A server of HTTP/1.1 might take the fields behind a body for some of the head.
#[test]
fn a_copy_ends_with_its_body() {
    rt::block_on(async {
        let app = h2_backend(|c, e| {
            if let Some(id) = whole(e) {
                c.answer(id, b"app");
            }
        });
        let l = StdListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let (tell, told) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                let (mut got, mut some) = (Vec::new(), [0u8; 4096]);
                while !got.windows(5).any(|w| w == b"0\r\n\r\n" || w == b"0\r\nx-") {
                    let n = std::io::Read::read(&mut s, &mut some).unwrap();
                    assert!(n > 0, "{}", String::from_utf8_lossy(&got));
                    got.extend_from_slice(&some[..n]);
                }
                s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").unwrap();
                tell.send(String::from_utf8(got).unwrap()).unwrap();
            }
        });
        let yaml = format!("sites:\n  a.test:\n    to: \"h2c://{}\"\n    mirror: {{ to: [\"{addr}\"] }}\n", app.addr);
        let (svc, p) = start(&yaml);
        client(move || {
            let mut c = h2c::Client::connect(p);
            let id = c.head("POST", "a.test", "/", &[], false);
            for piece in [&b"first, "[..], b"second"] {
                c.data(id, piece, false);
                std::thread::sleep(Duration::from_millis(50));
            }
            c.trailers(id, &[("x-role", "admin"), ("x-sum", "1")]);
            assert_eq!(c.read(id).status, 200);
            let mut s = connect(p);
            s.write_all(b"POST / HTTP/1.1\r\nhost: a.test\r\ntransfer-encoding: chunked\r\n\r\n7\r\nfirst, \r\n").unwrap();
            std::thread::sleep(Duration::from_millis(50));
            s.write_all(b"6\r\nsecond\r\n0\r\nx-role: admin\r\n\r\n").unwrap();
            assert_eq!(read_resp(&mut s, &mut Vec::new(), false).unwrap().status, 200);
        })
        .await;
        all_ended(&svc, 2).await;
        assert_eq!(ended(&svc), [2, 0, 0]);
        for _ in 0..2 {
            let copy = told.try_recv().unwrap();
            let (head, body) = copy.split_once("\r\n\r\n").unwrap();
            assert!(head.contains("transfer-encoding: chunked") && !copy.contains("x-role") && body.ends_with("\r\n0\r\n\r\n"), "{copy}");
            let text: String = body.split("\r\n").skip(1).step_by(2).collect();
            assert_eq!(text, "first, second");
        }
        assert!(app.seen.borrow().iter().all(|s| s.trailers.iter().any(|(n, v)| n == "x-role" && v == "admin")), "the server has them");
    });
}

/// The servers of a route are asked as that route asks them, whoever has the request copied.
#[test]
fn a_copy_goes_to_the_servers_of_a_route_as_its_own_requests_do() {
    rt::block_on(async {
        let (app, one_of, other) = (backend(|_| ok("app")), backend(|_| ok("")), backend(|_| ok("")));
        let yaml = format!(
            "sites:\n  a.test:\n    options: {{ send_name_header: x-ours }}\n    to: [\"{}\"]\n    mirror: {{ route: staging }}\n  b.test:\n    options: {{ send_name_header: x-theirs }}\n    routes:\n      - {{ name: staging, to: [\"{}\", \"{}\"], balance: uri }}\n",
            app.addr, one_of.addr, other.addr
        );
        let (svc, p) = start(&yaml);
        client(move || {
            for _ in 0..3 {
                for path in 0..20 {
                    assert_eq!(one(p, &get(&format!("/{path}"), "")).unwrap().status, 200);
                }
            }
            // What a client says to be a copy is none, whichever way it takes.
            for path in 0..20 {
                assert_eq!(one(p, format!("GET /{path} HTTP/1.1\r\nhost: b.test\r\nx-mirrored: 1\r\nX-Mirrored: 2\r\n\r\n").as_bytes()).unwrap().status, 200);
            }
        })
        .await;
        all_ended(&svc, 60).await;
        let paths = |b: &Backend, copies: bool| b.seen.borrow().iter().filter(|s| s.header("x-mirrored").is_some() == copies).map(|s| s.head.split(' ').nth(1).unwrap().to_owned()).collect::<std::collections::BTreeSet<_>>();
        let (here, there) = (paths(&one_of, true), paths(&other, true));
        assert!(here.len() + there.len() == 20 && !here.is_empty() && !there.is_empty(), "{here:?} {there:?}");
        assert_eq!((paths(&one_of, false), paths(&other, false)), (here, there), "each path has its server");
        for b in [&one_of, &other] {
            assert!(b.seen.borrow().iter().all(|s| s.header("x-theirs") == Some(b.addr.to_string()) && s.header("x-ours").is_none()));
        }
        assert!(app.seen.borrow().iter().all(|s| s.header("x-ours") == Some(app.addr.to_string())));
    });
}

/// A body of many megabytes, and a server that has to be asked again.
#[test]
fn a_large_copy_goes_to_another_server_too() {
    rt::block_on(async {
        let (app, mirror) = (backend(|_| ok("app")), backend(|_| ok("")));
        let gone = StdListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let (svc, p) = start(&yaml(&app, &format!("to: [\"{gone}\", \"{}\"], max_body: 32m, timeout: 20s", mirror.addr)));
        let body = text(20 << 20);
        let sent = body.clone();
        client(move || {
            for _ in 0..2 {
                assert_eq!(one(p, &post("/", &sent)).unwrap().status, 200);
                assert_eq!(one(p, &post_chunked("/", &sent[..100_000], 9000)).unwrap().status, 200);
            }
        })
        .await;
        all_ended(&svc, 4).await;
        assert_eq!(ended(&svc), [4, 0, 0]);
        let mut sizes: Vec<_> = mirror.seen.borrow().iter().map(|s| (s.body.len(), s.body == body[..s.body.len()])).collect();
        sizes.sort_unstable();
        assert_eq!(sizes, [(100_000, true), (100_000, true), (20 << 20, true), (20 << 20, true)]);
    });
}

/// What the proxy refuses before any server hears of it is not copied.
#[test]
fn a_request_that_has_no_length_is_not_copied() {
    rt::block_on(async {
        let mirror = backend(|_| ok(""));
        let yaml = format!("sites:\n  a.test:\n    to: \"uwsgi://127.0.0.1:1\"\n    retries: 0\n    mirror: {{ to: [\"{}\"] }}\n", mirror.addr);
        let (svc, p) = start(&yaml);
        client(move || assert_eq!(one(p, &post_chunked("/", &text(40_000), 9000)).unwrap().status, 411)).await;
        rt::sleep(Duration::from_millis(100)).await;
        assert_eq!((ended(&svc), mirror.seen.borrow().len()), ([0, 0, 0], 0));
    });
}

/// A client that has its answer and is gone does not take the copy along.
#[test]
fn a_copy_outlives_its_client() {
    rt::block_on(async {
        let app = backend(|_| ok("app"));
        let l = StdListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                let mut rest = [0u8; 1000];
                let n = std::io::Read::read(&mut s, &mut rest).unwrap();
                std::thread::sleep(Duration::from_millis(200));
                assert!(n > 0);
                s.write_all(&ok("late")).unwrap();
            }
        });
        let (svc, p) = start(&yaml(&app, &format!("to: [\"{addr}\"]")));
        client(move || assert_eq!(one(p, &get("/", "connection: close\r\n")).unwrap().status, 200)).await;
        assert_eq!(ended(&svc), [0, 0, 0]);
        all_ended(&svc, 1).await;
        assert_eq!(ended(&svc), [1, 0, 0]);
    });
}

#[test]
fn a_mirror_that_nobody_can_be_is_an_error_of_the_configuration() {
    let build = |mirror: &str| {
        let yaml = format!(
            "sites:\n  a.test:\n    routes:\n      - {{ name: a, to: 1.2.3.4:80, mirror: {{ route: {mirror} }} }}\n      - {{ name: php, path: /p, to: 1.2.3.4:9000, fastcgi: {{ docroot: /srv }} }}\n      - {{ name: gone, path: /r, redirect: {{ to: \"https://b.test/\" }} }}\n"
        );
        let config = uniproxy_config::from_yaml(&yaml, "t.yaml").unwrap_or_else(|e| panic!("{e:?}"));
        HttpService::build(&config, HttpOptions::default(), |_| Ok::<SocketAddr, String>(([127, 0, 0, 1], 1).into())).map(|_| ()).unwrap_err()
    };
    for (mirror, message) in [("nobody", "нет маршрута"), ("php", "нет серверов HTTP"), ("gone", "нет серверов HTTP"), ("a", "сам себе")] {
        let error = build(mirror);
        assert!(error.contains(message) && error.contains("t.yaml:4:"), "{mirror}: {error}");
    }
}
