//! `replace`: texts in the place of others in the bodies of answers.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener as StdListener};
use std::path::PathBuf;
use std::time::Duration;

use crate::support::front3::front3;
use crate::support::{Backend, Resp, Seen, backend, client, connect, h2c, h3c, ok, one, proxy, read_resp, service};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use uniproxy_http::HttpOptions;
use uniproxy_quic::Settings;
use uniproxy_rt as rt;

const LINKS: &str = "[{ from: \"http://old.test\", to: \"https://new.example\" }, { from: \"http://\", to: \"//\" }]";
const PAGE: &str = "<a href=\"http://old.test/a\">http://other</a> http://old.tes";
const NEW_PAGE: &str = "<a href=\"https://new.example/a\">//other</a> //old.tes";

/// A site `a.test` to `b` with `replace`, and `more` under it.
fn site(b: SocketAddr, replace: &str, more: &str) -> String {
    format!("sites:\n  a.test:\n    to: [\"{b}\"]\n    replace: {replace}\n{more}")
}

fn start(b: &Backend, replace: &str, more: &str) -> SocketAddr {
    proxy(&site(b.addr, replace, more), HttpOptions::default())
}

fn html(fields: &str, body: &[u8]) -> Vec<u8> {
    [format!("HTTP/1.1 200 OK\r\ncontent-type: text/html; charset=utf-8\r\ncontent-length: {}\r\n{fields}\r\n", body.len()).as_bytes(), body].concat()
}

fn chunked(body: &[u8], size: usize) -> Vec<u8> {
    let mut out = b"HTTP/1.1 200 OK\r\ncontent-type: Text/HTML\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
    for piece in body.chunks(size) {
        out.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
        out.extend_from_slice(piece);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\ndigest: sha-256=x\r\nx-end: 1\r\n\r\n");
    out
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = GzEncoder::new(Vec::new(), Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn gunzip(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    GzDecoder::new(data).read_to_end(&mut out).unwrap();
    out
}

fn get(path: &str, fields: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nhost: a.test\r\n{fields}\r\n").into_bytes()
}

fn text(r: &Resp) -> &str {
    std::str::from_utf8(&r.body).unwrap()
}

const ABOUT_THE_BYTES: &str = "etag: \"v1\"\r\nlast-modified: Sat, 26 Dec 2026 10:00:00 GMT\r\naccept-ranges: bytes\r\ncontent-md5: x\r\ndigest: sha-256=x\r\ncontent-digest: sha-256=:x:\r\nrepr-digest: sha-256=:x:\r\nx-other: 1\r\n";
const GONE: [&str; 7] = ["content-length", "last-modified", "accept-ranges", "content-md5", "digest", "content-digest", "repr-digest"];

#[test]
fn a_page_gets_new_texts_and_a_head_that_fits_them() {
    rt::block_on(async {
        let b = backend(|_| html(ABOUT_THE_BYTES, PAGE.as_bytes()));
        let p = start(&b, LINKS, "");
        client(move || {
            let (mut s, mut rest) = (connect(p), Vec::new());
            for _ in 0..3 {
                s.write_all(&get("/", "accept-encoding: br, gzip\r\n")).unwrap();
                let r = read_resp(&mut s, &mut rest, false).unwrap();
                assert_eq!((r.status, text(&r)), (200, NEW_PAGE));
                assert_eq!((r.header("etag").as_deref(), r.header("transfer-encoding").as_deref(), r.header("x-other").as_deref()), (Some("W/\"v1\""), Some("chunked"), Some("1")));
                for name in GONE {
                    assert!(r.header(name).is_none(), "{name}: {}", r.head);
                }
            }
            // The head for a HEAD is that of the page, which has no length that we know.
            s.write_all(b"HEAD / HTTP/1.1\r\nhost: a.test\r\n\r\n").unwrap();
            let r = read_resp(&mut s, &mut rest, true).unwrap();
            assert_eq!((r.status, r.header("etag").as_deref()), (200, Some("W/\"v1\"")));
            for name in GONE {
                assert!(r.header(name).is_none(), "HEAD, {name}: {}", r.head);
            }
        })
        .await;
        let seen = b.seen.borrow();
        assert!(seen[..3].iter().all(|s| s.header("accept-encoding").as_deref() == Some("identity") && s.head.matches("ccept-").count() == 1), "{}", seen[0].head);
        // (The body of the answer to the HEAD comes all the same from this server.)
        assert!(b.connections.get() <= 2, "the connections to the server are used again");
    });
}

#[test]
fn what_is_not_meant_stays_as_it_is() {
    rt::block_on(async {
        let head = |status: &str, kind: &str, more: &str| format!("HTTP/1.1 {status}\r\n{kind}{ABOUT_THE_BYTES}{more}content-length: {}\r\n\r\n{PAGE}", PAGE.len()).into_bytes();
        let b = backend(move |s: &Seen| match s.head.split(' ').nth(1).unwrap() {
            "/css" => head("200 OK", "content-type: text/css\r\n", ""),
            "/htmlx" => head("200 OK", "content-type: text/htmlx\r\n", ""),
            "/none" => head("200 OK", "", ""),
            "/two" => head("200 OK", "content-type: text/html\r\ncontent-type: text/plain\r\n", ""),
            "/part" => head("206 Partial Content", "content-type: text/html\r\n", "content-range: bytes 0-57/100\r\n"),
            "/br" => head("200 OK", "content-type: text/html\r\n", "content-encoding: br\r\n"),
            _ => html(ABOUT_THE_BYTES, b""),
        });
        let p = start(&b, LINKS, "");
        client(move || {
            for path in ["/css", "/htmlx", "/none", "/two", "/part", "/br", "/empty"] {
                let r = one(p, &get(path, "range: bytes=0-57\r\n")).unwrap();
                assert_eq!(text(&r), if path == "/empty" { "" } else { PAGE }, "{path}");
                assert_eq!((r.header("etag").as_deref(), r.header("accept-ranges").as_deref(), r.header("digest").as_deref()), (Some("\"v1\""), Some("bytes"), Some("sha-256=x")), "{path}");
                assert_eq!(r.header("content-length"), Some(r.body.len().to_string()), "{path}");
            }
        })
        .await;
        // Players of films on the same site ask for parts.
        assert!(b.seen.borrow().iter().all(|s| s.header("range").as_deref() == Some("bytes=0-57")));
    });
}

#[test]
fn a_304_speaks_of_the_page_that_the_client_has() {
    rt::block_on(async {
        let b = backend(|s: &Seen| {
            assert_eq!(s.header("if-none-match").as_deref(), Some("W/\"v1\""));
            let kind = if s.head.starts_with("GET /css") { "content-type: text/css\r\n" } else { "" };
            format!("HTTP/1.1 304 Not Modified\r\n{kind}etag: \"v1\"\r\nlast-modified: Sat, 26 Dec 2026 10:00:00 GMT\r\n\r\n").into_bytes()
        });
        let p = start(&b, LINKS, "");
        client(move || {
            for (path, tag) in [("/", "W/\"v1\""), ("/css", "\"v1\"")] {
                let r = one(p, &get(path, "if-none-match: W/\"v1\"\r\n")).unwrap();
                assert_eq!((r.status, r.header("etag").as_deref(), r.header("last-modified").is_some()), (304, Some(tag), path == "/css"));
            }
        })
        .await;
    });
}

/// A long page, and the same with the texts replaced.
fn long_page() -> (Vec<u8>, Vec<u8>) {
    let line = |i: usize| match i % 4 {
        0 => format!("{} http://old.test/{i}\n", "x".repeat(i % 97)),
        1 => format!("http:/http://http://old.tes{i}"),
        2 => "http://old.testhttp://old.test".to_owned(),
        _ => format!("http{}", "h".repeat(i % 5)),
    };
    let old: String = (0..8000).map(line).collect();
    let new = old.replace("http://old.test", "\u{1}").replace("http://", "//").replace('\u{1}', "https://new.example");
    (old.into_bytes(), new.into_bytes())
}

/// Wherever the server cuts its answer: in chunks, or in what it sends at a time.
#[test]
fn a_text_that_lies_across_pieces_is_found() {
    rt::block_on(async {
        let (old, new) = long_page();
        for size in [1, 7, 4096, 100_000] {
            let page = old.clone();
            let b = backend(move |_| chunked(&page, size));
            let p = start(&b, LINKS, "");
            let r = client(move || one(p, &get("/", "te: trailers\r\n")).unwrap()).await;
            assert!(r.body == new, "chunks of {size}");
        }
        // Without a length, in writes of 1 to 13 bytes, from a slow server.
        let l = StdListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.set_nodelay(true).unwrap();
            let _ = s.read(&mut [0; 4096]).unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: text/html\r\n\r\n").unwrap();
            let mut rest = PAGE.as_bytes();
            for n in (1..14).cycle() {
                let (now, more) = rest.split_at(n.min(rest.len()));
                s.write_all(now).unwrap();
                std::thread::sleep(Duration::from_millis(2));
                rest = more;
                if rest.is_empty() {
                    break;
                }
            }
        });
        let p = proxy(&site(addr, LINKS, "    health: off\n"), HttpOptions::default());
        let r = client(move || one(p, &get("/", "")).unwrap()).await;
        assert_eq!((text(&r), r.header("transfer-encoding").as_deref()), (NEW_PAGE, Some("chunked")));
    });
}

/// What the server has sent goes on at once, as far as it is no beginning of a text.
#[test]
fn a_page_that_comes_in_parts_is_not_held_up() {
    rt::block_on(async {
        let l = StdListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let (go_on, wait) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let _ = s.read(&mut [0; 4096]).unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ntransfer-encoding: chunked\r\n\r\n12\r\nfirst http://old.t\r\n").unwrap();
            wait.recv_timeout(Duration::from_secs(5)).unwrap();
            s.write_all(b"3\r\nest\r\n0\r\n\r\n").unwrap();
        });
        let p = proxy(&site(addr, LINKS, "    health: off\n"), HttpOptions::default());
        client(move || {
            let mut s = connect(p);
            s.write_all(&get("/", "")).unwrap();
            let mut got = Vec::new();
            while !got.windows(6).any(|w| w == b"first ") {
                let mut piece = [0; 1000];
                let n = s.read(&mut piece).expect("the first part before the last one is sent");
                assert!(n > 0);
                got.extend_from_slice(&piece[..n]);
            }
            assert!(!got.windows(4).any(|w| w == b"http"));
            go_on.send(()).unwrap();
            assert_eq!(text(&read_resp(&mut s, &mut got, false).unwrap()), "first https://new.example");
        })
        .await;
    });
}

/// HTTP/1.0 knows no chunks: the end of the connection is the end of the page.
#[test]
fn a_client_of_http10_gets_a_page_without_chunks() {
    rt::block_on(async {
        for coded in [false, true] {
            let b = backend(move |_| if coded { html("content-encoding: gzip\r\n", &gzip(PAGE.as_bytes())) } else { html("", PAGE.as_bytes()) });
            let p = start(&b, LINKS, "");
            let all = client(move || {
                let mut s = connect(p);
                s.write_all(b"GET / HTTP/1.0\r\nhost: a.test\r\nconnection: keep-alive\r\n\r\n").unwrap();
                let mut all = String::new();
                s.read_to_string(&mut all).unwrap();
                all
            })
            .await;
            let (head, body) = all.split_once("\r\n\r\n").unwrap();
            assert_eq!(body, NEW_PAGE, "{head}");
            assert!(!head.contains("chunked") && !head.contains("content-length") && head.contains("connection: close"), "{head}");
        }
    });
}

#[test]
fn a_compressed_answer_is_opened_and_ours_is_compressed_afterwards() {
    rt::block_on(async {
        let (old, new) = long_page();
        for more in ["", "    decompress: { response: auto }\n", "    compress: { min_size: 1b, algorithms: [gzip] }\n"] {
            for coded in [false, true] {
                let page = old.clone();
                let b = backend(move |_| if coded { html("content-encoding: gzip\r\netag: \"v1\"\r\n", &gzip(&page)) } else { html("etag: \"v1\"\r\n", &page) });
                let p = start(&b, LINKS, more);
                let r = client(move || one(p, &get("/", "accept-encoding: gzip\r\n")).unwrap()).await;
                let ours = more.contains("compress: { min_size");
                assert_eq!((r.header("content-encoding").as_deref(), r.header("etag").as_deref()), (ours.then_some("gzip"), Some("W/\"v1\"")), "{more} {coded}");
                let body = if ours { gunzip(&r.body) } else { r.body };
                assert!(body == new, "{more} coded: {coded}");
                let asked = b.seen.borrow()[0].header("accept-encoding");
                assert_eq!(asked.as_deref(), Some(if more.contains("decompress") { "gzip, deflate" } else { "identity" }));
            }
        }
    });
}

#[test]
fn the_cache_keeps_the_new_text() {
    rt::block_on(async {
        let b = backend(|_| html("cache-control: max-age=60\r\netag: \"v1\"\r\n", PAGE.as_bytes()));
        let p = start(&b, LINKS, "    cache: { size: 4m }\n");
        client(move || {
            for _ in 0..3 {
                let r = one(p, &get("/", "")).unwrap();
                assert_eq!((text(&r), r.header("etag").as_deref()), (NEW_PAGE, Some("W/\"v1\"")));
            }
            assert_eq!(one(p, &get("/", "if-none-match: W/\"v1\"\r\n")).unwrap().status, 304);
        })
        .await;
        assert_eq!(b.seen.borrow().len(), 1);
    });
}

#[test]
fn a_text_may_be_a_format_that_each_answer_fills_once() {
    rt::block_on(async {
        let b = backend(|_| html("x-place: berlin\r\n", b"HOST, HOST, PLACE, LONG, <head>, <head>"));
        let long = format!("%[req.hdr(x-long)]{}", "%[req.hdr(x-long)]".repeat(20));
        let strings = format!(
            "[{{ from: HOST, to: \"%[req.hdr(host),upper] 100%%\" }}, {{ from: PLACE, to: \"%[res.hdr(x-place)]\" }}, {{ from: LONG, to: \"{long}\" }}, {{ from: \"<head>\", to: \"<head><base>\", once: true }}]"
        );
        let p = start(&b, &strings, "");
        client(move || {
            let r = one(p, &get("/", "x-long: abc\r\n")).unwrap();
            assert_eq!(text(&r), format!("A.TEST 100%, A.TEST 100%, berlin, {}, <head><base>, <head>", "abc".repeat(21)));
            // One without an end is not put in.
            let r = one(p, &get("/", &format!("x-long: {}\r\n", "y".repeat(8000)))).unwrap();
            assert_eq!(text(&r), "A.TEST 100%, A.TEST 100%, berlin, LONG, <head><base>, <head>");
        })
        .await;
    });
}

#[test]
fn a_format_with_an_error_is_an_error_at_its_place() {
    let yaml = "sites:\n  a.test:\n    to: 1.2.3.4:80\n    replace:\n      - { from: a, to: \"%[no_such_thing]\" }\n";
    let config = uniproxy_config::from_yaml(yaml, "t.yaml").unwrap();
    let built = uniproxy_http::HttpService::build(&config, HttpOptions::default(), |_| Ok::<SocketAddr, String>(([127, 0, 0, 1], 1).into()));
    let error = built.map(|_| ()).unwrap_err();
    assert!(error.contains("t.yaml:5:") && error.contains("no_such_thing"), "{error}");
}

#[test]
fn a_route_has_its_own_texts_or_none() {
    rt::block_on(async {
        let b = backend(|s: &Seen| {
            let kind = if s.head.starts_with("GET /css") { "text/css" } else { "text/html" };
            format!("HTTP/1.1 200 OK\r\ncontent-type: {kind}\r\ncontent-length: 7\r\n\r\nOld old").into_bytes()
        });
        let yaml = format!(
            "sites:\n  a.test:\n    replace: [{{ from: old, to: site }}]\n    routes:\n\
             \x20     - {{ path: /own, to: [\"{0}\"], replace: {{ ignore_case: true, strings: [{{ from: old, to: own }}] }} }}\n\
             \x20     - {{ path: /css, to: [\"{0}\"], replace: {{ types: [text/*], strings: [{{ from: old, to: css }}] }} }}\n\
             \x20     - {{ path: /off, to: [\"{0}\"], replace: off }}\n\
             \x20     - {{ to: [\"{0}\"] }}\n",
            b.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        client(move || {
            for (path, expected) in [("/own", "own own"), ("/css", "Old css"), ("/off", "Old old"), ("/", "Old site")] {
                assert_eq!(text(&one(p, &get(path, "")).unwrap()), expected, "{path}");
            }
        })
        .await;
        assert_eq!(b.seen.borrow()[2].header("accept-encoding"), None, "the route without texts is as it was");
    });
}

#[test]
fn clients_of_http2_and_http3_get_it_as_well() {
    rt::block_on(async {
        let (old, new) = long_page();
        let b = backend(move |_| html("etag: \"v1\"\r\n", &old));
        let yaml = site(b.addr, LINKS, "");
        let (p, expected) = (proxy(&yaml, HttpOptions::default()), new.clone());
        client(move || {
            let mut c = h2c::Client::connect(p);
            let id = c.send("GET", "a.test", "/", &[], None);
            let r = c.read(id);
            assert!(r.body == expected && r.header("content-length").is_none() && r.header("etag") == Some("W/\"v1\""), "{:?}", r.headers);
        })
        .await;
        let c = h3c::Client::connect(front3(&service(&yaml, HttpOptions::default()), &["a.test"], None, Settings::default()), "a.test").await;
        let r = c.read(c.send("GET", "a.test", "/", &[], None)).await;
        assert!(r.body == new && r.header("content-length").is_none() && r.header("etag") == Some("W/\"v1\""));
    });
}

/// Whoever gets a cut page has to see that it is cut.
#[test]
fn a_page_that_the_server_cuts_is_cut_for_the_client() {
    rt::block_on(async {
        for answer in [&b"HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: 1000\r\nconnection: close\r\n\r\nhttp://old.te"[..], b"HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\nd\r\nhttp://old.te\r\n", b"HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\nzz\r\n"] {
            let b = backend(move |_| answer.to_vec());
            let p = start(&b, LINKS, "");
            let all = client(move || {
                let mut s = connect(p);
                s.write_all(&get("/", "")).unwrap();
                let mut all = Vec::new();
                let _ = s.read_to_end(&mut all);
                String::from_utf8(all).unwrap()
            })
            .await;
            assert!(all.starts_with("HTTP/1.1 200") && !all.ends_with("0\r\n\r\n"), "{all}");
        }
    });
}

/// A small page that becomes a large one, for a client that takes its time.
#[test]
fn a_page_may_grow() {
    rt::block_on(async {
        let b = backend(|_| html("", &[b'a'; 20_000]));
        let p = start(&b, &format!("[{{ from: a, to: \"{}\" }}]", "b".repeat(1000)), "");
        client(move || {
            let mut s = connect(p);
            s.write_all(&get("/", "")).unwrap();
            std::thread::sleep(Duration::from_millis(300));
            let r = read_resp(&mut s, &mut Vec::new(), false).unwrap();
            assert!(r.body.len() == 20_000_000 && r.body.iter().all(|&b| b == b'b'));
        })
        .await;
    });
}

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn files_from_the_disk_get_it_too() {
    let dir = Dir(std::env::temp_dir().join(format!("uniproxy-replace-{}", std::process::id())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let (old, new) = long_page();
    for (name, bytes) in [("a.html", PAGE.as_bytes()), ("a.html.gz", &gzip(b"compressed before")), ("a.css", PAGE.as_bytes()), ("long.html", &old)] {
        std::fs::write(dir.0.join(name), bytes).unwrap();
    }
    rt::block_on(async {
        let p = proxy(&format!("sites:\n  a.test:\n    files: \"{}\"\n    replace: {LINKS}\n", dir.0.display()), HttpOptions::default());
        client(move || {
            // The second time the files are in memory.
            for round in 0..2 {
                let r = one(p, &get("/a.html", "accept-encoding: gzip\r\n")).unwrap();
                assert_eq!((r.status, text(&r)), (200, NEW_PAGE), "{round}");
                assert!(r.header("etag").unwrap().starts_with("W/\"") && r.header("content-length").is_none() && r.header("last-modified").is_none() && r.header("accept-ranges").is_none(), "{}", r.head);
                let not_changed = one(p, &get("/a.html", &format!("if-none-match: {}\r\n", r.header("etag").unwrap()))).unwrap();
                assert_eq!((not_changed.status, not_changed.header("etag")), (304, r.header("etag")));
                let head = one(p, b"HEAD /a.html HTTP/1.1\r\nhost: a.test\r\n\r\n").unwrap();
                assert_eq!((head.status, head.header("etag"), head.header("content-length")), (200, r.header("etag"), None));
                // No part of the old text is to be had.
                for field in ["range: bytes=0-9", "range: bytes=0-9, 12-20", "if-modified-since: Sat, 26 Dec 2099 10:00:00 GMT"] {
                    let r = one(p, &get("/a.html", &format!("{field}\r\n"))).unwrap();
                    assert_eq!((r.status, text(&r)), (200, NEW_PAGE), "{field}");
                }
                assert_eq!(one(p, &get("/a.css", "range: bytes=0-9\r\n")).unwrap().status, 206);
                assert_eq!(one(p, &get("/a.css", "if-modified-since: Sat, 26 Dec 2099 10:00:00 GMT\r\n")).unwrap().status, 304);
                let css = one(p, &get("/a.css", "")).unwrap();
                assert_eq!((text(&css), css.header("content-length")), (PAGE, Some(PAGE.len().to_string())));
                assert!(css.header("etag").unwrap().starts_with('"') && css.header("last-modified").is_some());
                assert!(one(p, &get("/long.html", "")).unwrap().body == new);
            }
        })
        .await;
    });
}

/// A text that is made for each request is another one the next time, though the file has not changed.
#[test]
fn a_file_with_a_text_of_the_request_is_always_sent() {
    let dir = Dir(std::env::temp_dir().join(format!("uniproxy-replace-own-{}", std::process::id())));
    std::fs::create_dir_all(&dir.0).unwrap();
    std::fs::write(dir.0.join("a.html"), "for WHO").unwrap();
    rt::block_on(async {
        let p = proxy(&format!("sites:\n  a.test:\n    files: \"{}\"\n    replace: [{{ from: WHO, to: \"%[req.cook(who)]\" }}]\n", dir.0.display()), HttpOptions::default());
        client(move || {
            for who in ["anna", "bert"] {
                let r = one(p, &get("/a.html", &format!("cookie: who={who}\r\nif-none-match: *\r\n"))).unwrap();
                assert_eq!((r.status, text(&r), r.header("etag")), (200, format!("for {who}").as_str(), None));
            }
        })
        .await;
    });
}

/// The new text is not a way around the limits of the old answer: what goes in here is what the rules see.
#[test]
fn rules_on_the_answer_see_the_new_text() {
    rt::block_on(async {
        let b = backend(|_| html("", PAGE.as_bytes()));
        let p = start(&b, LINKS, "    http_response:\n      - \"set-header x-new yes if { res.body -m sub new.example }\"\n      - \"set-header x-old yes if { res.body -m sub old.test }\"\n      - \"set-header x-tag %[res.hdr(etag)]\"\n");
        let r = client(move || one(p, &get("/", "")).unwrap()).await;
        assert_eq!((text(&r), r.header("x-new").as_deref(), r.header("x-old")), (NEW_PAGE, Some("yes"), None));
        // Without the key nothing is asked of the server that the client has not asked.
        let b = backend(|_| ok("x"));
        let p = proxy(&format!("sites:\n{}", crate::support::site("a.test", b.addr)), HttpOptions::default());
        client(move || one(p, &get("/", "accept-encoding: br\r\n")).unwrap()).await;
        assert_eq!(b.seen.borrow()[0].header("accept-encoding").as_deref(), Some("br"));
    });
}

#[test]
fn texts_stand_before_and_after_a_page() {
    rt::block_on(async {
        let b = backend(|s| match s.head.split(' ').nth(1).unwrap() {
            "/chunked" => chunked(b"OLD page", 3),
            "/css" => b"HTTP/1.1 200 OK\r\ncontent-type: text/css\r\ncontent-length: 8\r\n\r\nOLD page".to_vec(),
            _ => html("", b"OLD page"),
        });
        let p = start(&b, "{ before: \"<OLD %[path]>\", after: \"<OLD>\" }", "    http_response: [\"set-header x-path %[path]\"]\n");
        let both = start(&b, "{ before: \"<OLD>\", strings: [{ from: OLD, to: NEW }] }", "    compress: on\n");
        client(move || {
            for path in ["/", "/chunked"] {
                let r = one(p, &get(path, "")).unwrap();
                assert_eq!((text(&r), r.header("content-length")), (format!("<OLD {path}>OLD page<OLD>").as_str(), None));
            }
            assert_eq!(text(&one(p, &get("/css", "")).unwrap()), "OLD page");
            assert_eq!(text(&one(both, &get("/", "")).unwrap()), "<OLD>NEW page");
        })
        .await;
    });
}
