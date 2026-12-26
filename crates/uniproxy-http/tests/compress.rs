//! `compress:` on a site: negotiation, framing, and both HTTP versions.

use crate::support;

use std::io::{Read, Write};

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

fn page() -> Vec<u8> {
    (0..400).flat_map(|i| format!("<p>line {i} of a compressible page</p>\n").into_bytes()).collect()
}

fn html(body: &[u8]) -> Vec<u8> {
    let mut r = format!("HTTP/1.1 200 OK\r\ncontent-type: text/html; charset=utf-8\r\netag: \"v1\"\r\ncontent-length: {}\r\n\r\n", body.len())
        .into_bytes();
    r.extend_from_slice(body);
    r
}

fn gunzip(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(b).read_to_end(&mut out).expect("valid gzip");
    out
}

fn unbrotli(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    brotli::Decompressor::new(b, 4096).read_to_end(&mut out).expect("valid brotli");
    out
}

fn get(p: std::net::SocketAddr, path: &str, ae: Option<&str>) -> Resp {
    let ae = ae.map(|v| format!("Accept-Encoding: {v}\r\n")).unwrap_or_default();
    one(p, format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n{ae}\r\n").as_bytes()).unwrap()
}

#[test]
fn negotiated_coding_is_applied_and_framing_is_chunked() {
    rt::block_on(async {
        let b = backend(|s| {
            let path = s.head.split(' ').nth(1).unwrap().to_string();
            match path.as_str() {
                "/small" => html(b"tiny"),
                "/png" => {
                    let body = vec![7u8; 5000];
                    let mut r = format!("HTTP/1.1 200 OK\r\ncontent-type: image/png\r\ncontent-length: {}\r\n\r\n", body.len()).into_bytes();
                    r.extend_from_slice(&body);
                    r
                }
                "/chunked" => {
                    let mut r = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
                    for part in page().chunks(1000) {
                        r.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
                        r.extend_from_slice(part);
                        r.extend_from_slice(b"\r\n");
                    }
                    r.extend_from_slice(b"0\r\n\r\n");
                    r
                }
                _ => html(&page()),
            }
        });
        let p = proxy(&format!("sites:\n  a.test:\n    to: [\"{}\"]\n    compress: on\n", b.addr), HttpOptions::default());
        let (gz, br, plain, small, png, chunked) = client(move || {
            (
                get(p, "/", Some("gzip")),
                get(p, "/", Some("gzip, br")),
                get(p, "/", None),
                get(p, "/small", Some("gzip")),
                get(p, "/png", Some("gzip")),
                get(p, "/chunked", Some("gzip;q=1, br;q=0")),
            )
        })
        .await;
        assert_eq!(gz.header("content-encoding").as_deref(), Some("gzip"));
        assert_eq!(gz.header("transfer-encoding").as_deref(), Some("chunked"));
        assert_eq!(gz.header("content-length"), None);
        assert_eq!(gz.header("vary").as_deref(), Some("Accept-Encoding"));
        assert_eq!(gz.header("etag").as_deref(), Some("W/\"v1\""), "a strong ETag is weakened");
        assert_eq!(gunzip(&gz.body), page());
        assert!(gz.body.len() < page().len() / 3);

        assert_eq!(br.header("content-encoding").as_deref(), Some("br"), "server preference: br first");
        assert_eq!(unbrotli(&br.body), page());

        assert_eq!(plain.header("content-encoding"), None);
        assert_eq!(plain.header("content-length").as_deref(), Some(page().len().to_string().as_str()));
        assert_eq!(plain.body, page());

        assert_eq!(small.header("content-encoding"), None, "below min_size");
        assert_eq!(png.header("content-encoding"), None, "images are not compressed");
        assert_eq!(png.body.len(), 5000);

        assert_eq!(chunked.header("content-encoding").as_deref(), Some("gzip"), "br;q=0 refused");
        assert_eq!(gunzip(&chunked.body), page());
    });
}

#[test]
fn keep_alive_continues_after_a_compressed_response() {
    rt::block_on(async {
        let b = backend(|_| html(&page()));
        let p = proxy(&format!("sites:\n  a.test:\n    to: [\"{}\"]\n    compress: {{ algorithms: [gzip] }}\n", b.addr), HttpOptions::default());
        let bodies = client(move || {
            let mut s = connect(p);
            let mut pending = Vec::new();
            (0..3)
                .map(|_| {
                    s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\nAccept-Encoding: gzip\r\n\r\n").unwrap();
                    read_resp(&mut s, &mut pending, false).unwrap().body
                })
                .collect::<Vec<_>>()
        })
        .await;
        for body in bodies {
            assert_eq!(gunzip(&body), page());
        }
        assert_eq!(b.connections.get(), 1);
    });
}

/// Over the rate a response goes as it is, at once.
#[test]
fn above_the_rate_nothing_is_compressed() {
    rt::block_on(async {
        let b = backend(|_| html(&page()));
        let limit = page().len() * 3 / 2;
        let yaml = format!("limits: {{ max_compression_rate: {limit}b }}\nsites:\n  a.test:\n    to: [\"{}\"]\n    compress: on\n", b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        let answers = client(move || (0..4).map(|_| get(p, "/", Some("gzip"))).collect::<Vec<_>>()).await;
        let coded: Vec<bool> = answers.iter().map(|r| r.header("content-encoding").is_some()).collect();
        assert_eq!(coded, [true, true, false, false]);
        assert_eq!(gunzip(&answers[1].body), page());
        assert_eq!(answers[3].body, page());
    });
}

#[test]
fn empty_response_at_min_size_zero_is_uncompressed_and_finishes_over_http2() {
    rt::block_on(async {
        let b = backend(|_| b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncache-control: public, max-age=60\r\ncontent-length: 0\r\n\r\n".to_vec());
        let yaml = format!(
            "sites:\n  a.test:\n    to: [\"{}\"]\n    compress: {{ algorithms: [gzip], min_size: 1b }}\n    cache: {{ size: 1m }}\n    http_request:\n      - \"set-method HEAD if {{ path /as-head }}\"\n",
            b.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        client(move || {
            let mut c = support::h2c::Client::connect(p);
            for path in ["/empty", "/empty", "/as-head"] {
                let id = c.send("GET", "a.test", path, &[("accept-encoding", "gzip")], None);
                let r = c.read(id);
                assert_eq!(r.status, 200, "{path}");
                assert_eq!(r.reset, None, "{path}");
                assert!(r.body.is_empty(), "{path}");
                assert_eq!(r.header("content-encoding"), None, "{path}: {:?}", r.headers);
                assert_eq!(r.header("vary"), None, "{path}: {:?}", r.headers);
            }
        })
        .await;
        // First `/empty` cached, second `/empty` served from cache, `/as-head` bypassed cache.
        assert_eq!(b.seen.borrow().len(), 2);
    });
}

/// Some old browsers say that they take gzip and do not (HAProxy knows them by the same words).
#[test]
fn a_browser_that_cannot_read_it_gets_no_compressed_answer() {
    rt::block_on(async {
        let b = backend(|_| html(&page()));
        for more in ["", "    cache: { size: 1m }\n"] {
            let p = proxy(&format!("sites:\n  a.test:\n    to: [\"{}\"]\n    compress: on\n{more}", b.addr), HttpOptions::default());
            let coding = client(move || {
                [
                    "Mozilla/4.0 (compatible; X)",
                    "Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.0)",
                    "Mozilla/5.0 (X11; Linux x86_64)",
                ]
                .map(|agent| {
                    let r = one(p, format!("GET / HTTP/1.1\r\nHost: a.test\r\nUser-Agent: {agent}\r\nAccept-Encoding: gzip\r\n\r\n").as_bytes()).unwrap();
                    assert_eq!(r.status, 200);
                    r.header("content-encoding")
                })
            })
            .await;
            assert_eq!(coding.each_ref().map(Option::as_deref), [None, Some("gzip"), Some("gzip")], "{more}");
        }
    });
}

/// A checksum of other bytes is worse than none.
#[test]
fn the_checksums_of_a_body_do_not_outlive_its_coding() {
    rt::block_on(async {
        let b = backend(|_| {
            let body = page();
            let sums = "content-md5: Q2hlY2sgSW50ZWdyaXR5IQ==\r\ndigest: sha-256=x\r\ncontent-digest: sha-256=:x:\r\nrepr-digest: sha-256=:x:\r\nx-kept: yes\r\n";
            [format!("HTTP/1.1 200 OK\r\ncontent-type: text/html\r\n{sums}content-length: {}\r\n\r\n", body.len()).as_bytes(), &body].concat()
        });
        let p = proxy(&format!("sites:\n  a.test:\n    to: [\"{}\"]\n    compress: on\n", b.addr), HttpOptions::default());
        let (packed, plain) = client(move || (get(p, "/", Some("gzip")), get(p, "/", None))).await;
        assert_eq!((packed.header("content-encoding").as_deref(), gunzip(&packed.body)), (Some("gzip"), page()));
        for name in ["content-md5", "digest", "content-digest", "repr-digest"] {
            assert_eq!(packed.header(name), None, "{name}");
            assert!(plain.header(name).is_some(), "{name}");
        }
        assert_eq!(packed.header("x-kept").as_deref(), Some("yes"));
    });
}

#[test]
fn a_checksum_behind_the_body_does_not_outlive_its_coding_either() {
    rt::block_on(async {
        let b = backend(|_| {
            let body = page();
            let head = format!("HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ntransfer-encoding: chunked\r\n\r\n{:x}\r\n", body.len());
            [head.as_bytes(), &body, b"\r\n0\r\nrepr-digest: sha-256=:x:\r\nx-end: 1\r\n\r\n"].concat()
        });
        let p = proxy(&format!("sites:\n  a.test:\n    to: [\"{}\"]\n    compress: on\n", b.addr), HttpOptions::default());
        client(move || {
            let mut c = support::h2c::Client::connect(p);
            for (accepts, sums) in [("gzip", 0), ("identity", 1)] {
                let s = c.send("GET", "a.test", "/", &[("accept-encoding", accepts)], None);
                let r = c.read(s);
                assert_eq!(r.header("content-encoding").is_some(), sums == 0);
                let of = |name: &str| r.trailers.iter().filter(|(n, _)| n == name).count();
                assert_eq!((of("repr-digest"), of("x-end")), (sums, 1), "{accepts}: {:?}", r.trailers);
            }
        })
        .await;
    });
}
