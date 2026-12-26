//! `max_body` of sites and routes, in the place of `limits.max_body`.

use std::io::Write;
use std::net::SocketAddr;

use crate::support::front3::front3;
use crate::support::{Backend, backend, client, connect, h2c, h3c, ok, one, proxy, read_resp, service};
use flate2::Compression;
use flate2::write::GzEncoder;
use uniproxy_http::HttpOptions;
use uniproxy_quic::Settings;
use uniproxy_rt as rt;

/// `a.test` takes 1000 bytes, and other sizes on some paths; all the others 100.
const SITES: &str = "\
limits: { max_body: 100b }
sites:
  a.test:
    max_body: 1000b
    routes:
      - { path: /small, to: [\"APP\"], max_body: 10b }
      - { path: /large, to: [\"APP\"], max_body: 5000b }
      - { path: /any, to: [\"APP\"], max_body: off }
      - { path: /elsewhere, use_route: large }
      - { path: /silent, use_route: silent }
      - { to: [\"APP\"] }
  b.test:
    routes:
      - { name: large, path: /large, to: [\"APP\"], max_body: 5000b }
      - { name: silent, to: [\"APP\"] }
";

/// The path, the host, and the largest body that goes there.
const LIMITS: [(&str, &str, usize); 8] = [
    ("/", "a.test", 1000),
    ("/small", "a.test", 10),
    ("/large", "a.test", 5000),
    ("/any", "a.test", 300_000),
    ("/elsewhere", "a.test", 5000),
    // The route is another site's and says nothing: the request came to this one.
    ("/silent", "a.test", 1000),
    ("/silent", "b.test", 100),
    ("/large", "b.test", 5000),
];

fn app() -> Backend {
    backend(|seen| ok(&seen.body.len().to_string()))
}

fn yaml(app: &Backend) -> String {
    SITES.replace("APP", &app.addr.to_string())
}

fn post(path: &str, host: &str, n: usize) -> Vec<u8> {
    [format!("POST {path} HTTP/1.1\r\nhost: {host}\r\ncontent-length: {n}\r\n\r\n").into_bytes(), vec![b'x'; n]].concat()
}

/// In chunks of at most 1000 bytes.
fn post_chunked(path: &str, host: &str, n: usize) -> Vec<u8> {
    let mut out = format!("POST {path} HTTP/1.1\r\nhost: {host}\r\ntransfer-encoding: chunked\r\n\r\n").into_bytes();
    for piece in vec![b'x'; n].chunks(1000) {
        out.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
        out.extend_from_slice(piece);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

fn expect(p: SocketAddr, what: &str, most: usize, ask: impl Fn(SocketAddr, usize) -> (u16, Vec<u8>)) {
    assert_eq!(ask(p, most), (200, most.to_string().into_bytes()), "{what}: {most} bytes");
    if most < 300_000 {
        assert_eq!(ask(p, most + 1).0, 413, "{what}: one more than {most} bytes");
    }
}

#[test]
fn a_route_and_a_site_take_the_place_of_the_common_limit_in_both_directions() {
    rt::block_on(async {
        let b = app();
        let p = proxy(&yaml(&b), HttpOptions::default());
        client(move || {
            for (path, host, most) in LIMITS {
                let one = |req: &[u8]| one(p, req).map(|r| (r.status, r.body)).unwrap();
                expect(p, &format!("{host}{path} with a length"), most, |_, n| one(&post(path, host, n)));
                expect(p, &format!("{host}{path} in chunks"), most, |_, n| one(&post_chunked(path, host, n)));
            }
        })
        .await;
        let most = |s: &crate::support::Seen| LIMITS.iter().filter(|(path, ..)| s.head.starts_with(&format!("POST {path} "))).map(|l| l.2).max();
        assert!(b.seen.borrow().iter().all(|s| Some(s.body.len()) <= most(s)), "a server got more than the limit");
    });
}

#[test]
fn http2_and_http3_have_the_same_limits() {
    rt::block_on(async {
        let b = app();
        let yaml = yaml(&b);
        let p = proxy(&yaml, HttpOptions::default());
        client(move || {
            for (path, host, most) in LIMITS {
                for announced in [true, false] {
                    expect(p, &format!("{host}{path} over HTTP/2, announced: {announced}"), most, |p, n| {
                        let (length, body) = (n.to_string(), vec![b'x'; n]);
                        let fields = [("content-length", length.as_str())];
                        let mut c = h2c::Client::connect(p);
                        let id = c.send("POST", host, path, if announced { &fields } else { &[] }, Some(&body));
                        let r = c.read(id);
                        (r.status, r.body)
                    });
                }
            }
        })
        .await;
        let front = front3(&service(&yaml, HttpOptions::default()), &["a.test", "b.test"], None, Settings::default());
        for (path, host, most) in LIMITS {
            let c = h3c::Client::connect(front, host).await;
            for announced in [true, false] {
                for (n, status) in [(most, 200), (most + 1, 413)] {
                    let length = n.to_string();
                    let fields = [("content-length", length.as_str())];
                    let r = c.read(c.send("POST", host, path, if announced { &fields } else { &[] }, Some(&vec![b'x'; n]))).await;
                    assert!(r.status == status || path == "/any", "{host}{path} over HTTP/3, {n} bytes, announced: {announced}: {}", r.status);
                }
            }
        }
    });
}

#[test]
fn who_announces_too_much_is_told_before_sending_it() {
    rt::block_on(async {
        let b = app();
        let p = proxy(&yaml(&b), HttpOptions::default());
        client(move || {
            for (path, n) in [("/small", 11), ("/", 1001), ("/large", 5001)] {
                let mut s = connect(p);
                s.write_all(format!("PUT {path} HTTP/1.1\r\nhost: a.test\r\nexpect: 100-continue\r\ncontent-length: {n}\r\n\r\n").as_bytes()).unwrap();
                let r = read_resp(&mut s, &mut Vec::new(), false).unwrap();
                assert_eq!((r.status, r.header("connection").as_deref()), (413, Some("close")), "{path}");
            }
        })
        .await;
        assert_eq!((b.seen.borrow().len(), b.connections.get()), (0, 0));
    });
}

/// The rules of the site wait for the body, when nobody knows the route yet.
#[test]
fn a_route_that_is_chosen_after_the_body_has_come_keeps_its_limit() {
    rt::block_on(async {
        for rule in ["wait-for-body time 5s", "set-var(txn.a) req.body"] {
            let b = app();
            let site = format!("    max_body: 1000b\n    http_request:\n      - \"{rule}\"\n");
            let p = proxy(&yaml(&b).replacen("    max_body: 1000b\n", &site, 1), HttpOptions::default());
            client(move || {
                for (path, host, most) in LIMITS.into_iter().filter(|l| l.1 == "a.test") {
                    let one = |req: &[u8]| one(p, req).map(|r| (r.status, r.body)).unwrap();
                    expect(p, &format!("{path}, {rule}, with a length"), most, |_, n| one(&post(path, host, n)));
                    expect(p, &format!("{path}, {rule}, in chunks"), most, |_, n| one(&post_chunked(path, host, n)));
                    expect(p, &format!("{path}, {rule}, over HTTP/2"), most, |p, n| {
                        let mut c = h2c::Client::connect(p);
                        let id = c.send("POST", host, path, &[], Some(&vec![b'x'; n]));
                        let r = c.read(id);
                        (r.status, r.body)
                    });
                }
            })
            .await;
        }
    });
}

#[test]
fn an_opened_body_is_counted_as_the_server_gets_it() {
    rt::block_on(async {
        let b = app();
        let p = proxy(&yaml(&b).replacen("    max_body: 1000b\n", "    max_body: 1000b\n    decompress: { request: auto }\n", 1), HttpOptions::default());
        client(move || {
            let packed = |n: usize| {
                let mut e = GzEncoder::new(Vec::new(), Compression::default());
                e.write_all(&vec![b'x'; n]).unwrap();
                e.finish().unwrap()
            };
            for (path, n, status) in [("/", 1000, 200), ("/", 1001, 413), ("/large", 5000, 200), ("/large", 5001, 413), ("/any", 50_000, 200)] {
                let body = packed(n);
                assert!(body.len() < 1000);
                let head = format!("POST {path} HTTP/1.1\r\nhost: a.test\r\ncontent-encoding: gzip\r\ncontent-length: {}\r\n\r\n", body.len());
                assert_eq!(one(p, &[head.as_bytes(), &body].concat()).unwrap().status, status, "{path} {n}");
            }
        })
        .await;
    });
}

/// Who keeps to the limit is not held up by it, however much it sends in all.
#[test]
fn many_bodies_of_the_largest_size_go_over_one_connection() {
    rt::block_on(async {
        let b = app();
        let p = proxy(&yaml(&b), HttpOptions::default());
        client(move || {
            let (mut s, mut rest) = (connect(p), Vec::new());
            for i in 0..500 {
                let (path, n) = [("/small", 10), ("/large", 5000), ("/", 1000)][i % 3];
                s.write_all(&if i % 2 == 0 { post(path, "a.test", n) } else { post_chunked(path, "a.test", n) }).unwrap();
                let r = read_resp(&mut s, &mut rest, false).unwrap();
                assert_eq!((r.status, r.body), (200, n.to_string().into_bytes()), "request {i}");
            }
        })
        .await;
        assert_eq!(b.seen.borrow().len(), 500);
    });
}

/// What cannot be packed any more becomes a little larger by that. The limit is for what the client sends.
#[test]
fn a_body_that_is_packed_on_its_way_is_counted_as_it_came() {
    rt::block_on(async {
        let b = backend(|seen| {
            let mut open = Vec::new();
            std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(&seen.body[..]), &mut open).unwrap();
            ok(&format!("{} {}", seen.header("content-encoding").unwrap_or_default(), open.len()))
        });
        let p = proxy(&format!("sites:\n  a.test:\n    to: [\"{}\"]\n    max_body: 20000b\n    compress: {{ requests: gzip }}\n", b.addr), HttpOptions::default());
        client(move || {
            // Noise: xorshift.
            let mut x = 88_172_645_463_325_252_u64;
            let noise: Vec<u8> = std::iter::repeat_with(|| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 32) as u8
            })
            .take(20_001)
            .collect();
            for n in [2_000, 10_000, 20_000, 20_001] {
                let plain = [format!("POST / HTTP/1.1\r\nhost: a.test\r\ncontent-type: text/plain\r\ncontent-length: {n}\r\n\r\n").as_bytes(), &noise[..n]].concat();
                let chunks = [format!("POST / HTTP/1.1\r\nhost: a.test\r\ncontent-type: text/plain\r\ntransfer-encoding: chunked\r\n\r\n{n:x}\r\n").as_bytes(), &noise[..n], b"\r\n0\r\n\r\n"].concat();
                for request in [plain, chunks] {
                    let r = one(p, &request).unwrap();
                    match n {
                        20_001 => assert_eq!(r.status, 413),
                        _ => assert_eq!((r.status, String::from_utf8(r.body).unwrap()), (200, format!("gzip {n}"))),
                    }
                }
            }
        })
        .await;
    });
}
