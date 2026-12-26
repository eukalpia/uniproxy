//! Static files: an `.svgz` is sent with its encoding, a `.php` index does not hide the next one,
//! a `Range` whose positions are both past any file is ignored as malformed, and a 304 keeps the
//! `Vary` of the variant it stands for.

use crate::support;

use std::fs;
use std::path::PathBuf;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

/// A directory of the test's own, removed at its end.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str, files: &[(&str, &[u8])]) -> Dir {
        let dir = std::env::temp_dir().join(format!("uniproxy-audit-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("www")).unwrap();
        for (path, bytes) in files {
            let p = dir.join("www").join(path);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, bytes).unwrap();
        }
        Dir(dir)
    }

    fn root(&self) -> String {
        self.0.join("www").display().to_string()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn get(p: std::net::SocketAddr, path: &str, extra: &str) -> Resp {
    one(p, format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n{extra}\r\n").as_bytes()).unwrap()
}

#[test]
fn an_svgz_is_sent_with_the_gzip_encoding_it_has() {
    let dir = Dir::new("svgz", &[("a.svgz", &[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])]);
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let yaml = format!("sites:\n  a.test:\n    files: {{ root: {} }}\n    to: [\"{}\"]\n", dir.root(), b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        let r = client(move || get(p, "/a.svgz", "Accept-Encoding: gzip\r\n")).await;
        assert_eq!(r.status, 200);
        assert_eq!(r.header("content-type").as_deref(), Some("image/svg+xml"));
        assert_eq!(r.header("content-encoding").as_deref(), Some("gzip"), "{}", r.head);
    });
}

#[test]
fn a_php_index_does_not_hide_the_index_after_it() {
    let dir = Dir::new("index", &[("d/index.php", b"<?php"), ("d/index.html", b"html")]);
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let yaml = format!("sites:\n  a.test:\n    files: {{ root: {}, index: [index.php, index.html] }}\n    to: [\"{}\"]\n", dir.root(), b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        let r = client(move || get(p, "/d/", "")).await;
        assert_eq!(r.status, 200, "{}", r.head);
        assert_eq!(r.body, b"html");
        assert!(b.seen.borrow().is_empty(), "the files answer, the backend is not asked");
    });
}

#[test]
fn a_range_whose_positions_are_both_past_the_limit_is_ignored() {
    let dir = Dir::new("range", &[("a.txt", b"0123456789")]);
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let yaml = format!("sites:\n  a.test:\n    files: {{ root: {} }}\n    to: [\"{}\"]\n", dir.root(), b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        // Both are larger than any number a position can be: the first is above the last, so the
        // field is not valid, and RFC 9110 14.2 says to ignore it.
        let r = client(move || get(p, "/a.txt", "Range: bytes=18446744073709551617-18446744073709551616\r\n")).await;
        assert_eq!(r.status, 200, "{}", r.head);
        assert_eq!(r.body, b"0123456789");
    });
}

#[test]
fn an_svgz_under_compress_is_not_encoded_twice() {
    let dir = Dir::new("svgz-compress", &[("a.svgz", &[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])]);
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let yaml = format!("sites:\n  a.test:\n    compress: on\n    files: {{ root: {} }}\n    to: [\"{}\"]\n", dir.root(), b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        let r = client(move || get(p, "/a.svgz", "Accept-Encoding: gzip\r\n")).await;
        assert_eq!(r.status, 200);
        assert_eq!(r.header("content-encoding").as_deref(), Some("gzip"), "{}", r.head);
    });
}

#[test]
fn a_304_keeps_the_vary_of_the_answer_it_stands_for() {
    let text = "plain text that a compressor takes, ".repeat(200);
    let dir = Dir::new("vary304", &[("a.txt", text.as_bytes())]);
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let yaml = format!("sites:\n  a.test:\n    compress: on\n    files: {{ root: {} }}\n    to: [\"{}\"]\n", dir.root(), b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        let (full, not_modified) = client(move || {
            let full = get(p, "/a.txt", "Accept-Encoding: gzip\r\n");
            let etag = full.header("etag").unwrap_or_default();
            let not_modified = get(p, "/a.txt", &format!("Accept-Encoding: gzip\r\nIf-None-Match: {etag}\r\n"));
            (full, not_modified)
        })
        .await;
        // Field values are compared without their case: the proxy writes its own `Vary` in lower case.
        let vary = |r: &Resp| r.header("vary").map(|v| v.to_ascii_lowercase());
        assert_eq!(vary(&full).as_deref(), Some("accept-encoding"), "{}", full.head);
        assert_eq!(not_modified.status, 304, "{}", not_modified.head);
        assert_eq!(vary(&not_modified).as_deref(), Some("accept-encoding"), "{}", not_modified.head);
    });
}

/// A directory whose only index is a program is not a directory with an index: no redirect to it.
#[test]
fn a_directory_whose_only_index_is_a_program_is_not_redirected_to() {
    let dir = Dir::new("phpdir", &[("d/index.php", b"<?php echo 1;")]);
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        for index in ["", ", index: [index.php]"] {
            let yaml = format!("sites:\n  a.test:\n    files: {{ root: {}{index} }}\n    to: [\"{}\"]\n", dir.root(), b.addr);
            let p = proxy(&yaml, HttpOptions::default());
            let r = client(move || get(p, "/d", "")).await;
            assert_eq!(r.status, 200, "index={index}: {}", r.head);
            assert_eq!(r.body, b"x", "index={index}");
        }
    });
}
