//! `decompress:` and `compress: { requests }`: bodies that get another coding on their way.

use crate::support;

use std::io::{Read, Write};
use std::net::SocketAddr;

use flate2::Compression;
use flate2::write::{GzEncoder, ZlibEncoder};
use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = GzEncoder::new(Vec::new(), Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn text(lines: usize) -> Vec<u8> {
    (0..lines).flat_map(|i| format!("line {i} of {}\n", i * 7919 % 10_007).into_bytes()).collect()
}

fn chunked(data: &[u8], size: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for part in data.chunks(size) {
        out.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
        out.extend_from_slice(part);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

/// A request with a body of a declared length.
fn post(coding: &str, body: &[u8]) -> Vec<u8> {
    let mut r = format!("POST /up HTTP/1.1\r\nHost: a.test\r\nContent-Type: text/plain\r\nContent-Encoding: {coding}\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    r.extend_from_slice(body);
    r
}

fn post_chunked(coding: &str, body: &[u8], size: usize) -> Vec<u8> {
    let mut r = format!("POST /up HTTP/1.1\r\nHost: a.test\r\nContent-Encoding: {coding}\r\nTransfer-Encoding: chunked\r\n\r\n").into_bytes();
    r.extend_from_slice(&chunked(body, size));
    r
}

fn behind(how: &str) -> (Backend, SocketAddr) {
    let b = backend(|_| ok("done"));
    let p = proxy(&format!("limits: {{ max_body: 64m }}\nsites:\n  a.test:\n    to: [\"{}\"]\n    {how}\n", b.addr), HttpOptions::default());
    (b, p)
}

#[test]
fn the_server_gets_the_body_of_a_request_opened() {
    rt::block_on(async {
        let (b, p) = behind("decompress: { request: auto }");
        // One that goes with the head, one that does not, and one that is large before it is opened.
        let bodies = [text(10), text(30_000), text(400_000)];
        for body in bodies {
            let mut zlib = ZlibEncoder::new(Vec::new(), Compression::fast());
            zlib.write_all(&body).unwrap();
            let (gz, zlib) = (gzip(&body), zlib.finish().unwrap());
            let requests = [post("gzip", &gz), post("deflate", &zlib), post_chunked("x-gzip", &gz, 700), post_chunked("gzip", &gz, 100_000)];
            for request in requests {
                let status = client(move || one(p, &request).map(|r| r.status)).await;
                assert_eq!(status, Some(200));
                let seen = b.seen.borrow_mut().pop().unwrap();
                assert!(seen.body == body, "{} bytes of {}", seen.body.len(), body.len());
                assert_eq!((seen.header("content-encoding"), seen.header("content-length")), (None, None), "{}", seen.head);
                assert_eq!(seen.header("transfer-encoding").as_deref(), Some("chunked"));
            }
        }
        // The client's connection goes on after such a request.
        let both = [post("gzip", &gzip(&text(50))), post("gzip", &gzip(&text(30_000)))].concat();
        let statuses = client(move || {
            let mut s = connect(p);
            s.write_all(&both).unwrap();
            let mut pending = Vec::new();
            [0; 2].map(|_| read_resp(&mut s, &mut pending, false).map(|r| r.status))
        })
        .await;
        assert_eq!(statuses, [Some(200); 2]);
        assert!(b.seen.borrow()[1].body == text(30_000));
    });
}

#[test]
fn a_request_over_http2_is_opened_too_with_its_trailers_behind_it() {
    rt::block_on(async {
        let (b, p) = behind("decompress: { request: always }");
        let body = text(60_000);
        let gz = gzip(&body);
        let statuses = client(move || {
            let mut c = h2c::Client::connect(p);
            let whole = c.send("POST", "a.test", "/", &[("content-encoding", "gzip")], Some(&gz));
            let whole = c.read(whole).status;
            let parts = c.head("POST", "a.test", "/", &[("content-encoding", "gzip")], false);
            for (i, part) in gz.chunks(5000).enumerate() {
                c.data(parts, part, (i + 1) * 5000 >= gz.len());
            }
            (whole, c.read(parts).status)
        })
        .await;
        assert_eq!(statuses, (200, 200));
        for seen in b.seen.borrow().iter() {
            assert!(seen.body == body, "{} bytes", seen.body.len());
            assert_eq!(seen.header("content-encoding"), None);
        }
    });
}

#[test]
fn what_cannot_be_opened_passes_or_is_refused() {
    rt::block_on(async {
        for (how, br, plain) in [("auto", 200, 200), ("always", 415, 200)] {
            let (b, p) = behind(&format!("decompress: {{ request: {how} }}"));
            let statuses = client(move || {
                let plain = b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4\r\n\r\ntext";
                [one(p, &post("br", b"whatever")), one(p, plain)].map(|r| r.unwrap().status)
            })
            .await;
            assert_eq!(statuses, [br, plain], "{how}");
            let seen = b.seen.borrow();
            assert_eq!(seen.last().unwrap().body, b"text");
            if how == "auto" {
                assert_eq!((seen[0].body.as_slice(), seen[0].header("content-encoding").as_deref()), (&b"whatever"[..], Some("br")));
            }
        }
    });
}

#[test]
fn a_body_that_is_broken_is_a_400_and_does_not_reach_the_server_whole() {
    rt::block_on(async {
        let (b, p) = behind("decompress: { request: auto }");
        let small = gzip(&text(10));
        let large = gzip(&text(100_000));
        let mut wrong = large.clone();
        let at = wrong.len() - 5;
        wrong[at] ^= 1;
        let cut = |gz: &[u8]| gz[..gz.len() - 3].to_vec();
        let requests = [post("gzip", &cut(&small)), post("gzip", b"no gzip at all"), post("gzip", &[&small[..], b"x"].concat()), post("gzip", &cut(&large)), post_chunked("gzip", &wrong, 9000)];
        for (i, request) in requests.into_iter().enumerate() {
            let status = client(move || one(p, &request).map(|r| r.status)).await;
            assert_eq!(status, Some(400), "request {i}");
        }
        assert!(b.seen.borrow().iter().all(|s| s.body != text(100_000)));
    });
}

#[test]
fn a_body_that_grows_beyond_all_reason_is_a_413() {
    rt::block_on(async {
        let bomb = gzip(&vec![0; 30_000_000]);
        assert!(bomb.len() < 40_000);
        for (how, expected) in [("request: auto", 413), ("request: auto, max_ratio: 2000", 200), ("request: auto, max_ratio: off", 200)] {
            let (_b, p) = behind(&format!("decompress: {{ {how} }}"));
            let request = post("gzip", &bomb);
            let status = client(move || one(p, &request).map(|r| r.status)).await;
            assert_eq!(status, Some(expected), "{how}");
        }
        // `limits.max_body` counts what the server gets.
        let (_b, p) = behind("decompress: { request: auto, max_ratio: off }");
        let request = post("gzip", &gzip(&vec![0; 65 * 1024 * 1024]));
        assert_eq!(client(move || one(p, &request).map(|r| r.status)).await, Some(413));
    });
}

#[test]
fn a_request_is_compressed_for_a_server_that_takes_it() {
    rt::block_on(async {
        let (b, p) = behind("compress: { algorithms: off, requests: gzip }");
        let body = text(20_000);
        let (small, large) = (text(3), body.clone());
        let plain = |body: &[u8], kind: &str| {
            let mut r = format!("POST / HTTP/1.1\r\nHost: a.test\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
            r.extend_from_slice(body);
            r
        };
        let requests = [plain(&large, "text/plain"), plain(&small, "text/plain"), plain(&large, "image/png")];
        let answers = client(move || requests.map(|r| one(p, &r).unwrap().status)).await;
        assert_eq!(answers, [200; 3]);
        let seen = b.seen.borrow();
        assert_eq!(seen[0].header("content-encoding").as_deref(), Some("gzip"));
        assert!(seen[0].body.len() < body.len() / 2);
        let mut opened = Vec::new();
        flate2::read::GzDecoder::new(&seen[0].body[..]).read_to_end(&mut opened).unwrap();
        assert!(opened == body);
        assert_eq!((seen[1].header("content-encoding"), &seen[1].body), (None, &small));
        assert_eq!((seen[2].header("content-encoding"), &seen[2].body), (None, &body));
    });
}

/// Answers with what the path names; `/kept` and `/closed` differ in how the body ends.
fn origin(s: &Seen) -> Vec<u8> {
    let path = s.head.split(' ').nth(1).unwrap().to_string();
    let head = |more: &str| format!("HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\netag: \"v1\"\r\nvary: Accept-Encoding, Origin\r\naccept-ranges: bytes\r\n{more}\r\n").into_bytes();
    let body = gzip(&text(30_000));
    let length = format!("content-encoding: gzip\r\ncontent-length: {}\r\n", body.len());
    match path.as_str() {
        "/kept" => [head(&length), body].concat(),
        "/chunked" => [head("content-encoding: gzip\r\ntransfer-encoding: chunked\r\n"), chunked(&body, 900)].concat(),
        "/closed" => [head("content-encoding: gzip\r\nconnection: close\r\n"), body].concat(),
        "/broken" => [head(&length), body[..body.len() - 4].to_vec(), b"oops".to_vec()].concat(),
        "/br" => [head("content-encoding: br\r\ncontent-length: 4\r\n"), b"brbr".to_vec()].concat(),
        "/head" => head(&length),
        "/part" => b"HTTP/1.1 206 Partial Content\r\ncontent-encoding: gzip\r\ncontent-range: bytes 0-3/9\r\ncontent-length: 4\r\n\r\n\x1f\x8b\x08\x00".to_vec(),
        "/304" => b"HTTP/1.1 304 Not Modified\r\ncontent-encoding: gzip\r\netag: \"v1\"\r\n\r\n".to_vec(),
        _ => ok("plain"),
    }
}

fn before(how: &str) -> (Backend, SocketAddr) {
    let b = backend(origin);
    let p = proxy(&format!("sites:\n  a.test:\n    to: [\"{}\"]\n    {how}\n", b.addr), HttpOptions::default());
    (b, p)
}

fn ask(p: SocketAddr, method: &str, path: &str, more: &str) -> Resp {
    one(p, format!("{method} {path} HTTP/1.1\r\nHost: a.test\r\n{more}\r\n").as_bytes()).unwrap()
}

#[test]
fn a_response_is_opened_whatever_its_framing_is() {
    rt::block_on(async {
        let (b, p) = before("decompress: { response: auto }");
        let answers = client(move || ["/kept", "/chunked", "/closed"].map(|path| ask(p, "GET", path, "Accept-Encoding: br\r\n"))).await;
        for (i, r) in answers.iter().enumerate() {
            assert!(r.status == 200 && r.body == text(30_000), "answer {i}: {} bytes", r.body.len());
            let of = |name| r.header(name);
            assert_eq!((of("content-encoding"), of("content-length"), of("accept-ranges")), (None, None, None), "answer {i}");
            assert_eq!((of("etag").as_deref(), of("vary").as_deref()), (Some("W/\"v1\""), Some("Origin")), "answer {i}");
        }
        let offered: Vec<String> = b.seen.borrow()[0].head.lines().filter(|l| l.to_ascii_lowercase().starts_with("accept-encoding")).map(str::to_string).collect();
        assert_eq!(offered.len(), 2, "the client's own and that of the proxy: {offered:?}");
        // The connections to the server are used again, except the one that ended.
        let answers = client(move || (0..4).map(|_| ask(p, "GET", "/kept", "").status).collect::<Vec<_>>()).await;
        assert_eq!(answers, [200; 4]);
        assert!(b.connections.get() <= 2, "{} connections", b.connections.get());
    });
}

#[test]
fn a_response_over_http2_and_one_that_is_compressed_again() {
    rt::block_on(async {
        let (_b, p) = before("decompress: { response: always }\n    compress: { algorithms: [br] }");
        let (plain, packed) = client(move || {
            let mut c = h2c::Client::connect(p);
            let (plain, packed) = (c.send("GET", "a.test", "/chunked", &[], None), c.send("GET", "a.test", "/kept", &[("accept-encoding", "br")], None));
            (c.read(plain), c.read(packed))
        })
        .await;
        assert!(plain.status == 200 && plain.body == text(30_000), "{} bytes", plain.body.len());
        assert_eq!(packed.header("content-encoding"), Some("br"));
        let mut opened = Vec::new();
        brotli::Decompressor::new(&packed.body[..], 4096).read_to_end(&mut opened).unwrap();
        assert!(opened == text(30_000));
    });
}

#[test]
fn responses_that_cannot_be_opened() {
    rt::block_on(async {
        for (how, br, part, offered) in [("auto", 200, 206, true), ("always", 502, 502, false)] {
            let (b, p) = before(&format!("decompress: {{ response: {how} }}"));
            let more = "Accept-Encoding: br\r\nRange: bytes=0-3\r\n";
            let answers = client(move || [ask(p, "GET", "/br", more), ask(p, "GET", "/part", more), ask(p, "GET", "/304", more), ask(p, "GET", "/none", more)]).await;
            assert_eq!(answers.each_ref().map(|r| r.status), [br, part, 304, 200], "{how}");
            assert_eq!(answers[2].header("content-encoding").as_deref(), Some("gzip"), "{how}: the entry of a cache is what it was");
            let seen = b.seen.borrow();
            assert_eq!((seen[0].header("range").is_some(), seen[0].head.contains(": br\r\n")), (offered, offered), "{how}: {}", seen[0].head);
        }
    });
}

#[test]
fn a_head_request_hears_what_a_get_would() {
    rt::block_on(async {
        let (b, p) = before("decompress: { response: always }");
        let answers = client(move || [0; 3].map(|_| ask(p, "HEAD", "/head", ""))).await;
        for r in &answers {
            assert_eq!((r.status, r.header("content-encoding"), r.header("content-length")), (200, None, None));
        }
        assert_eq!(b.connections.get(), 1);
    });
}

#[test]
fn a_response_that_is_broken_is_cut() {
    rt::block_on(async {
        let (_b, p) = before("decompress: { response: auto }");
        let answer = client(move || {
            let mut s = connect(p);
            s.write_all(b"GET /broken HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            let mut all = Vec::new();
            let _ = s.read_to_end(&mut all);
            all
        })
        .await;
        assert!(answer.starts_with(b"HTTP/1.1 200"));
        assert!(!answer.ends_with(b"0\r\n\r\n"), "it must not look whole");
    });
}

#[test]
fn the_cache_keeps_what_was_opened() {
    rt::block_on(async {
        let (b, p) = before("decompress: { response: auto }\n    cache: { size: 32m, max_object: 4m }");
        let answers = client(move || [ask(p, "GET", "/kept", "Accept-Encoding: gzip\r\n"), ask(p, "GET", "/kept", "")]).await;
        assert!(answers.iter().all(|r| r.status == 200 && r.body == text(30_000)));
        assert!(b.seen.borrow().len() <= 2);
    });
}

#[test]
fn a_server_that_is_not_to_compress_does_not_hear_that_the_client_takes_it() {
    rt::block_on(async {
        for (how, heard) in [("compress: { offload: true, min_size: 1b }", [false, true]), ("compress: on", [true, true])] {
            let (b, p) = before(how);
            // One that the proxy compresses for, and one that takes only what it cannot do.
            let codings = client(move || ["gzip", "zstd"].map(|c| ask(p, "GET", "/none", &format!("Accept-Encoding: {c}\r\n")).status)).await;
            assert_eq!(codings, [200; 2]);
            let seen = b.seen.borrow();
            assert_eq!([0, 1].map(|i| seen[i].header("accept-encoding").is_some()), heard, "{how}");
        }
    });
}
