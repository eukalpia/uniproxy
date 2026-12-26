//! Answers that are made into something else on their way into the cache, or come over another protocol: for all who wait
//! for them, and when they are renewed.

use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

use crate::support::fcgi::{self, app};
use crate::support::origin::{Step, answer, origin};
use crate::support::*;

const FIELDS: &str = "cache-control: max-age=1\r\netag: \"1\"\r\ncontent-type: text/html\r\n";

fn site(to: SocketAddr, more: &str) -> String {
    format!("sites:\n  a.test:\n    to: [\"{to}\"]\n    cache: {{ size: 16m, max_object: 4m, coalesce: true, keep: 1h }}\n    http_after_response:\n      - \"set-header x-cache %[res.cache_status]\"\n{more}")
}

fn get(p: SocketAddr, fields: &str) -> Resp {
    one(p, format!("GET /page HTTP/1.1\r\nHost: a.test\r\n{fields}\r\n").as_bytes()).unwrap()
}

/// Many at once, and what each of them gets.
fn crowd(p: SocketAddr, n: usize) -> Vec<Resp> {
    let all: Vec<_> = (0..n).map(|_| std::thread::spawn(move || get(p, ""))).collect();
    all.into_iter().map(|one| one.join().unwrap()).collect()
}

fn zipped(text: &str) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), Default::default());
    encoder.write_all(text.as_bytes()).unwrap();
    encoder.finish().unwrap()
}

/// What the rules, `replace` and `decompress` make of a body is made once, for all, and is what the cache keeps.
#[test]
fn a_body_that_is_changed_on_its_way_is_for_all() {
    rt::block_on(async {
        let page = format!("<p>OLD</p>{}", "a line of text\n".repeat(20_000));
        for (more, is_zipped, expected, field) in [
            ("    replace: [{ from: OLD, to: NEW }]\n", false, page.replace("OLD", "NEW"), None),
            ("    decompress: { response: always }\n", true, page.clone(), None),
            ("    decompress: { response: always }\n    replace: [{ from: OLD, to: NEW }]\n", true, page.replace("OLD", "NEW"), None),
            ("    http_response:\n      - \"wait-for-body time 2s at-least 100\"\n      - \"set-header x-seen %[res.body,bytes(3,3)]\"\n", false, page.clone(), Some("OLD")),
            ("    decompress: { response: always }\n    http_response:\n      - \"wait-for-body time 2s at-least 100\"\n      - \"set-header x-seen %[res.body,bytes(3,3)]\"\n", true, page.clone(), Some("OLD")),
        ] {
            let body = if is_zipped { zipped(&page) } else { page.clone().into_bytes() };
            let b = origin(move |head, _| {
                if head.contains("if-none-match: \"1\"\r\n") {
                    return vec![Step::Send(format!("HTTP/1.1 304 Not Modified\r\n{FIELDS}\r\n").into_bytes())];
                }
                vec![Step::Wait(200), answer("200 OK", &format!("{FIELDS}{}", if is_zipped { "content-encoding: gzip\r\n" } else { "" }), &body)]
            });
            let p = proxy(&site(b.addr, more), HttpOptions::default());
            let expected = Arc::new(expected);
            let (wanted, what) = (expected.clone(), more);
            client(move || {
                for r in crowd(p, 12) {
                    assert!(r.status == 200 && r.body == wanted.as_bytes(), "{what}: {} bytes, {}", r.body.len(), r.head);
                    assert_eq!((r.header("x-seen").as_deref(), r.header("content-encoding")), (field, None), "{what}");
                }
            })
            .await;
            assert_eq!(b.asked(), 1, "{more}");
            rt::sleep(Duration::from_millis(1100)).await;
            client(move || {
                let r = get(p, "");
                assert!(r.body == expected.as_bytes(), "{what}: {}", r.head);
                assert_eq!(r.header("x-cache").as_deref(), Some("REVALIDATED"), "{what}");
            })
            .await;
            assert_eq!(b.asked(), 2, "{more}");
        }
    });
}

#[test]
fn an_application_is_asked_once_for_all_and_whether_it_has_changed() {
    let app = app(|got| {
        if got.get("HTTP_IF_NONE_MATCH") == "\"1\"" {
            return fcgi::answer(&format!("Status: 304 Not Modified\r\n{FIELDS}\r\n"));
        }
        std::thread::sleep(Duration::from_millis(200));
        fcgi::answer(&format!("{FIELDS}\r\nfrom the application"))
    });
    rt::block_on(async {
        let p = proxy(&site(app.addr, "    fastcgi: { docroot: /srv/www, index: index.php }\n"), HttpOptions::default());
        client(move || assert!(crowd(p, 10).iter().all(|r| r.body == b"from the application"))).await;
        assert_eq!(app.got.lock().unwrap().len(), 1);
        rt::sleep(Duration::from_millis(1100)).await;
        client(move || {
            let r = get(p, "");
            assert_eq!((r.body.as_slice(), r.header("x-cache").as_deref()), (&b"from the application"[..], Some("REVALIDATED")));
        })
        .await;
        assert_eq!(app.got.lock().unwrap().len(), 2);
    });
}

/// The server speaks HTTP/2: many wait for one stream.
#[test]
fn an_answer_over_http2_is_for_all_as_well() {
    rt::block_on(async {
        let body = "x".repeat(300_000);
        let of_server = body.clone();
        let b = origin(move |_, _| vec![Step::Wait(200), answer("200 OK", FIELDS, of_server.as_bytes())]);
        // (The one behind it speaks HTTP/2 on its side for clients, and is a proxy itself.)
        let behind = proxy(&format!("sites:\n  a.test:\n    to: [\"{}\"]\n", b.addr), HttpOptions::default());
        let p = proxy(&site(behind, "").replace(&format!("to: [\"{behind}\"]"), &format!("to: \"h2c://{behind}\"")), HttpOptions::default());
        client(move || assert!(crowd(p, 20).iter().all(|r| r.body == body.as_bytes()))).await;
        assert_eq!(b.asked(), 1);
    });
}

/// How long a body is is seen when it goes by, and not in a field that a rule has written.
#[test]
fn the_length_is_that_of_the_body() {
    rt::block_on(async {
        for rule in ["set-header content-length 3", "replace-header content-length .* 3000", "del-header content-length"] {
            let b = backend(|_| b"HTTP/1.1 200 OK\r\ncache-control: max-age=60\r\ncontent-length: 10\r\n\r\n0123456789".to_vec());
            let yaml = format!("sites:\n  a.test:\n    to: [\"{}\"]\n    cache: {{ size: 4m, coalesce: true }}\n    http_response: [\"{rule}\"]\n", b.addr);
            let p = proxy(&yaml, HttpOptions::default());
            client(move || {
                for _ in 0..3 {
                    let r = one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
                    assert_eq!((r.status, r.body.as_slice(), r.header("content-length").as_deref()), (200, &b"0123456789"[..], Some("10")), "{rule}");
                }
            })
            .await;
            assert_eq!(b.seen.borrow().len(), 1, "{rule}: it is stored");
        }
        // Clients count in 63 bits: a length beyond that is none, though a rule says it.
        for (length, told) in [("9223372036854775807", Some("9223372036854775807")), ("9223372036854775808", None), ("9999999999999999999", None)] {
            let b = backend(|_| b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\nconnection: close\r\n\r\n".to_vec());
            let p = proxy(&format!("sites:\n  a.test:\n    to: [\"{}\"]\n    http_response: [\"set-header content-length {length}\"]\n", b.addr), HttpOptions::default());
            let r = client(move || one(p, b"HEAD / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
            assert_eq!((r.status, r.header("content-length").as_deref()), (200, told));
        }
    });
}
