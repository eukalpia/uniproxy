//! `show cache`: one line per cache and per fresh entry, as HAProxy prints them, and no more than
//! a thousand entries in one answer.

use crate::support;

use std::net::SocketAddr;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

fn api(admin: SocketAddr, cmd: &str) -> String {
    let req = format!("POST /api HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {TOKEN}\r\nContent-Length: {}\r\n\r\n{cmd}", cmd.len());
    String::from_utf8(one(admin, req.as_bytes()).unwrap().body).unwrap()
}

fn yaml(b: SocketAddr) -> String {
    format!("api: {{ token: \"{TOKEN}\" }}\nsites:\n  a.test:\n    to: [\"{b}\"]\n    cache: {{ size: 4m }}\n")
}

#[test]
fn show_cache_lists_the_cache_and_its_fresh_entries() {
    rt::block_on(async {
        let b = backend(|s| {
            let path = s.head.split(' ').nth(1).unwrap().to_string();
            let body = format!("body {path}");
            format!("HTTP/1.1 200 OK\r\ncache-control: max-age=60\r\ncontent-length: {}\r\n\r\n{body}", body.len()).into_bytes()
        });
        let svc = service(&yaml(b.addr), HttpOptions::default());
        let front = support::front(&svc, None);
        let admin = admin_of(&svc, Some(TOKEN));
        let out = client(move || {
            for path in ["/a", "/b"] {
                one(front, format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n\r\n").as_bytes()).unwrap();
            }
            api(admin, "show cache")
        })
        .await;
        let lines: Vec<&str> = out.lines().collect();
        assert!(lines[0].starts_with("0x") && lines[0].contains(": a.test (shctx:0x"), "{out}");
        assert!(lines[0].ends_with(", available blocks:4095)"), "a 4 MiB cache has 4095 KiB free after an empty start: {out}");
        let entries: Vec<&&str> = lines.iter().filter(|l| l.contains(" hash:")).collect();
        assert_eq!(entries.len(), 2, "one line per entry: {out}");
        assert!(entries.iter().all(|l| l.contains(" vary:0x") && l.contains(" type:full size:7 (1 blocks), refcount:") && l.contains(" expire:")), "{out}");
        assert!(entries.iter().all(|l| l.rsplit("expire:").next().unwrap().parse::<u64>().is_ok_and(|e| e > 0 && e <= 60)), "{out}");
    });
}

#[test]
fn an_empty_cache_is_a_line_and_no_entries() {
    rt::block_on(async {
        let b = backend(|s| {
            let cache = if s.head.contains("/ns ") { "no-store" } else { "max-age=60" };
            format!("HTTP/1.1 200 OK\r\ncache-control: {cache}\r\ncontent-length: 1\r\n\r\nx").into_bytes()
        });
        let svc = service(&yaml(b.addr), HttpOptions::default());
        let front = support::front(&svc, None);
        let admin = admin_of(&svc, Some(TOKEN));
        let out = client(move || {
            one(front, b"GET /ns HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            api(admin, "show cache")
        })
        .await;
        assert_eq!(out.lines().filter(|l| !l.starts_with('#')).count(), 1, "{out}");
        assert!(out.contains(": a.test (shctx:"), "{out}");
        assert!(out.ends_with("# a.test requests hit:0, miss:1, expired:0, stale:0, updating:0, revalidated:0, bypass:0\n"), "{out}");
    });
}

#[test]
fn one_answer_holds_at_most_a_thousand_entries() {
    rt::block_on(async {
        let b = backend(|_| {
            let body = "x";
            format!("HTTP/1.1 200 OK\r\ncache-control: max-age=60\r\ncontent-length: {}\r\n\r\n{body}", body.len()).into_bytes()
        });
        let svc = service(&yaml(b.addr), HttpOptions::default());
        let front = support::front(&svc, None);
        let admin = admin_of(&svc, Some(TOKEN));
        let out = client(move || {
            for i in 0..1005 {
                one(front, format!("GET /{i} HTTP/1.1\r\nHost: a.test\r\n\r\n").as_bytes()).unwrap();
            }
            api(admin, "show cache")
        })
        .await;
        let entries = out.lines().filter(|l| l.contains(" hash:")).count();
        assert_eq!(entries, 1000, "the answer stops at a thousand entries");
        assert!(out.lines().any(|l| l.starts_with("# not every entry is shown")), "{out}");
    });
}
