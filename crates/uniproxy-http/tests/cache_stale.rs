//! `cache.stale` and the renewal of old answers: what clients see of a server that is slow, broken or away.

use std::cell::Cell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::{Duration, Instant};

use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

use crate::support::origin::{Origin, Step, answer, origin};
use crate::support::*;

fn site(b: SocketAddr, cache: &str, more: &str) -> String {
    format!("sites:\n  a.test:\n    routes:\n      - to: [\"{b}\"]\n        retries: 0\n        timeouts: {{ connect: 1s, request: 3s }}\n    cache: {{ size: 4m{cache} }}\n    http_after_response:\n      - \"set-header x-cache %[res.cache_status]\"\n{more}")
}

fn get(p: SocketAddr, path: &str, fields: &str) -> Resp {
    one(p, format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n{fields}\r\n").as_bytes()).unwrap_or_else(|| panic!("no answer for {path}"))
}

/// The status, the body, and what the cache has done.
fn told(r: &Resp) -> (u16, String, String) {
    (r.status, String::from_utf8(r.body.clone()).unwrap(), r.header("x-cache").unwrap_or_default())
}

fn is(status: u16, body: &str, cache: &str) -> (u16, String, String) {
    (status, body.to_owned(), cache.to_owned())
}

/// Until an answer that was fresh for a second is not any more.
async fn grow_old() {
    rt::sleep(Duration::from_millis(1100)).await;
}

/// The first answer to each path is good for a second. After that the server does what `then` says.
fn once_good(then: impl Fn(&str) -> Vec<Step> + 'static) -> Origin {
    let seen = std::cell::RefCell::new(std::collections::HashSet::new());
    origin(move |head, _| {
        let path = head.split(' ').nth(1).unwrap().to_owned();
        if seen.borrow_mut().insert(path.clone()) {
            let fields = if path == "/strict" { "cache-control: max-age=1, must-revalidate\r\netag: \"1\"\r\n" } else { "cache-control: max-age=1\r\netag: \"1\"\r\n" };
            return vec![answer("200 OK", fields, format!("old {path}").as_bytes())];
        }
        then(&path)
    })
}

#[test]
fn an_old_answer_stands_in_for_every_kind_of_failure() {
    rt::block_on(async {
        let b = once_good(|path| match path {
            "/500" | "/502" | "/503" | "/504" => vec![answer(&format!("{} Bad", &path[1..]), "", b"trouble")],
            "/closed" => vec![Step::Close],
            "/junk" => vec![Step::Send(b"nonsense\r\n\r\n".to_vec()), Step::Close],
            "/hangs" | "/strict" => vec![Step::Hang],
            _ => vec![answer(&format!("{} Else", &path[1..]), "", b"an answer")],
        });
        let p = proxy(&site(b.addr, ", stale: { if_error: 1h, after: 300ms }", ""), HttpOptions::default());
        let paths = ["/500", "/502", "/503", "/504", "/closed", "/junk", "/hangs"];
        client(move || {
            for path in paths.iter().chain(&["/strict", "/404", "/501"]) {
                assert_eq!(told(&get(p, path, "")), is(200, &format!("old {path}"), "MISS"));
                assert_eq!(told(&get(p, path, "")), is(200, &format!("old {path}"), "HIT"));
            }
        })
        .await;
        grow_old().await;
        client(move || {
            for path in paths {
                let began = Instant::now();
                let r = get(p, path, "");
                assert_eq!(told(&r), is(200, &format!("old {path}"), "STALE"));
                assert!(r.header("age").unwrap().parse::<u64>().unwrap() >= 1, "{}", r.head);
                assert!(began.elapsed() < Duration::from_millis(1500), "{path}: {:?}", began.elapsed());
                // A client that has it is told that.
                assert_eq!(told(&get(p, path, "If-None-Match: \"1\"\r\n")), is(304, "", "STALE"));
                let head = one(p, format!("HEAD {path} HTTP/1.1\r\nHost: a.test\r\n\r\n").as_bytes()).unwrap();
                assert_eq!((head.status, head.header("x-cache").as_deref(), head.header("content-length")), (200, Some("STALE"), Some((4 + path.len()).to_string())));
            }
            // These are answers.
            assert_eq!(told(&get(p, "/404", "")), is(404, "an answer", "EXPIRED"));
            assert_eq!(told(&get(p, "/501", "")), is(501, "an answer", "EXPIRED"));
            // And this one is not to be had without the server.
            assert_eq!(get(p, "/strict", "").status, 504);
        })
        .await;
    });
}

#[test]
fn without_the_key_an_error_is_an_error() {
    rt::block_on(async {
        let b = once_good(|_| vec![answer("503 Bad", "", b"trouble")]);
        let p = proxy(&site(b.addr, "", ""), HttpOptions::default());
        client(move || assert_eq!(get(p, "/a", "").status, 200)).await;
        grow_old().await;
        client(move || assert_eq!(told(&get(p, "/a", "")), is(503, "trouble", "MISS"))).await;
        assert!(b.seen.borrow().iter().all(|head| !head.to_ascii_lowercase().contains("if-none-match")));
    });
}

/// The answer of the server is passed on as it is, when there is nothing to give in its place.
#[test]
fn an_error_of_the_server_stays_its_own() {
    rt::block_on(async {
        let b = once_good(|_| vec![answer("503 Bad", "x-own: yes\r\n", b"back at noon")]);
        let p = proxy(&site(b.addr, ", stale: { if_error: 1h }, keep: 1h", ""), HttpOptions::default());
        client(move || assert_eq!(get(p, "/strict", "").status, 200)).await;
        grow_old().await;
        client(move || {
            let r = get(p, "/strict", "");
            assert_eq!((told(&r), r.header("x-own").as_deref()), (is(503, "back at noon", "EXPIRED"), Some("yes")));
        })
        .await;
    });
}

/// A server that has just failed is not waited for by the next ones, and asked again after a moment.
#[test]
fn a_server_that_is_away_is_not_seen() {
    rt::block_on(async {
        let good = Rc::new(Cell::new(false));
        let is_good = good.clone();
        let b = once_good(move |path| if is_good.get() { vec![answer("200 OK", "cache-control: max-age=60\r\n", format!("new {path}").as_bytes())] } else { vec![Step::Hang] });
        let p = proxy(&site(b.addr, ", stale: { if_error: 1h, after: 200ms }", ""), HttpOptions::default());
        client(move || assert_eq!(told(&get(p, "/a", "")), is(200, "old /a", "MISS"))).await;
        grow_old().await;
        client(move || {
            assert_eq!(told(&get(p, "/a", "")), is(200, "old /a", "STALE"));
            // The fetch goes on, and gives up after three seconds. Whoever comes meanwhile waits a little, like the first.
            std::thread::sleep(Duration::from_millis(3200));
            let began = Instant::now();
            for _ in 0..20 {
                assert_eq!(told(&get(p, "/a", "")), is(200, "old /a", "STALE"));
            }
            assert!(began.elapsed() < Duration::from_millis(150), "{:?}", began.elapsed());
        })
        .await;
        assert_eq!(b.asked(), 2, "one fetch for all of them");
        // It comes back.
        good.set(true);
        b.released.set(true);
        rt::sleep(Duration::from_millis(5000)).await;
        client(move || {
            assert_eq!(told(&get(p, "/a", "")), is(200, "new /a", "EXPIRED"));
            assert_eq!(told(&get(p, "/a", "")), is(200, "new /a", "HIT"));
        })
        .await;
    });
}

#[test]
fn an_old_answer_is_given_at_once_while_one_request_renews_it() {
    rt::block_on(async {
        let b = once_good(|path| vec![Step::Wait(300), answer("200 OK", "cache-control: max-age=60\r\n", format!("new {path}").as_bytes())]);
        let p = proxy(&site(b.addr, ", stale: { while_revalidate: 1h }", ""), HttpOptions::default());
        client(move || assert_eq!(told(&get(p, "/a", "")), is(200, "old /a", "MISS"))).await;
        grow_old().await;
        client(move || {
            let began = Instant::now();
            let all: Vec<_> = (0..50).map(|_| std::thread::spawn(move || told(&get(p, "/a", "")))).collect();
            for one in all {
                assert_eq!(one.join().unwrap(), is(200, "old /a", "UPDATING"));
            }
            assert!(began.elapsed() < Duration::from_millis(290), "nobody has waited: {:?}", began.elapsed());
            std::thread::sleep(Duration::from_millis(500));
            assert_eq!(told(&get(p, "/a", "")), is(200, "new /a", "HIT"));
        })
        .await;
        assert_eq!(b.asked(), 2);
    });
}

/// The server says how long its answers may be used, and the operator how long at most.
#[test]
fn the_server_can_ask_for_old_answers() {
    rt::block_on(async {
        let told_by = |cache_control: &'static str| origin(move |_, n| if n == 0 { vec![answer("200 OK", &format!("cache-control: {cache_control}\r\n"), b"old")] } else { vec![answer("503 Bad", "", b"trouble")] });
        for (cache_control, cache, status) in [
            ("max-age=1, stale-if-error=600", ", stale: {}", 200),
            ("max-age=1, stale-if-error=600", "", 503),
            ("max-age=1, stale-if-error=0", ", stale: { if_error: 1h }", 503),
            ("max-age=1, stale-while-revalidate=600", ", stale: {}", 200),
            ("max-age=1, stale-if-error=600, proxy-revalidate", ", stale: { if_error: 1h }", 503),
        ] {
            let b = told_by(cache_control);
            let p = proxy(&site(b.addr, cache, ""), HttpOptions::default());
            client(move || assert_eq!(get(p, "/a", "").status, 200)).await;
            grow_old().await;
            client(move || assert_eq!(get(p, "/a", "").status, status, "{cache_control} {cache}")).await;
        }
    });
}

/// The body comes once. After that the server says that it is still good, and with which fields.
#[test]
fn an_old_answer_is_renewed_without_its_body() {
    rt::block_on(async {
        let b = origin(|head, n| {
            let fields = format!("cache-control: max-age=1\r\netag: \"1\"\r\nlast-modified: Tue, 14 Nov 2023 00:00:00 GMT\r\nx-n: {n}\r\nx-internal: yes\r\n");
            if head.contains("if-none-match: \"1\"\r\n") && head.contains("if-modified-since: Tue, 14 Nov 2023 00:00:00 GMT\r\n") {
                vec![Step::Send(format!("HTTP/1.1 304 Not Modified\r\n{fields}\r\n").into_bytes())]
            } else {
                vec![answer("200 OK", &fields, b"the body")]
            }
        });
        let p = proxy(&site(b.addr, ", keep: 1h", "    http_response:\n      - del-header x-internal\n"), HttpOptions::default());
        client(move || assert_eq!(told(&get(p, "/a", "")), is(200, "the body", "MISS"))).await;
        for n in 1..=2 {
            grow_old().await;
            client(move || {
                // Whatever the client has: that is between us and him.
                let r = get(p, "/a", if n == 1 { "If-None-Match: \"0\"\r\n" } else { "" });
                assert_eq!((told(&r), r.header("x-n")), (is(200, "the body", "REVALIDATED"), Some(n.to_string())));
                assert_eq!(r.header("x-internal"), None, "the rules run on the fields of a 304 as well");
                let r = get(p, "/a", "If-None-Match: \"1\"\r\n");
                assert_eq!((told(&r), r.header("x-n")), (is(304, "", "HIT"), None), "a 304 tells what it must");
            })
            .await;
        }
        grow_old().await;
        client(move || assert_eq!(told(&get(p, "/a", "If-None-Match: \"1\"\r\n")), is(304, "", "REVALIDATED"))).await;
        assert_eq!(b.asked(), 4);
        assert!(!b.seen.borrow()[1].contains("\"0\""), "{}", b.seen.borrow()[1]);
    });
}

/// Compressed here, the answer has another name for the client than for the server.
#[test]
fn a_compressed_copy_is_renewed_as_well() {
    rt::block_on(async {
        let text = "a line of text\n".repeat(200);
        let b = origin(move |head, _| {
            let fields = "cache-control: max-age=1\r\netag: \"1\"\r\ncontent-type: text/plain\r\n";
            if head.contains("if-none-match: \"1\"\r\n") { vec![Step::Send(format!("HTTP/1.1 304 Not Modified\r\n{fields}\r\n").into_bytes())] } else { vec![answer("200 OK", fields, text.as_bytes())] }
        });
        let p = proxy(&site(b.addr, ", keep: 1h", "    compress: on\n"), HttpOptions::default());
        let ask = move || client(move || get(p, "/a", "Accept-Encoding: gzip\r\n"));
        let first = ask().await;
        assert_eq!((first.header("content-encoding").as_deref(), first.header("x-cache").as_deref()), (Some("gzip"), Some("MISS")));
        grow_old().await;
        let again = ask().await;
        assert_eq!((again.header("content-encoding").as_deref(), again.header("x-cache").as_deref()), (Some("gzip"), Some("REVALIDATED")), "{}", again.head);
        assert!(again.body == first.body && again.header("etag") == first.header("etag"));
        assert!(again.head.to_ascii_lowercase().contains("vary: accept-encoding"));
        assert_eq!(b.asked(), 2);
    });
}

/// A 304 that does not go together with the old answer: it is asked for once more, without conditions.
#[test]
fn a_304_that_says_too_little_or_too_much_is_not_believed() {
    rt::block_on(async {
        for extra in ["set-cookie: sid=1\r\n", "cache-control: private\r\n", "etag: \"2\"\r\n", "vary: *\r\n"] {
            let b = origin(move |head, n| match n {
                0 => vec![answer("200 OK", "cache-control: max-age=1\r\nx-tag: 1\r\netag: \"1\"\r\n", b"old")],
                _ if head.contains("if-none-match") => vec![Step::Send(format!("HTTP/1.1 304 Not Modified\r\n{extra}\r\n").into_bytes())],
                _ => vec![answer("200 OK", "cache-control: private\r\n", b"new")],
            });
            let p = proxy(&site(b.addr, ", keep: 1h", ""), HttpOptions::default());
            client(move || assert_eq!(told(&get(p, "/a", "")), is(200, "old", "MISS"))).await;
            grow_old().await;
            client(move || {
                let r = get(p, "/a", "");
                assert_eq!((r.status, r.body.as_slice(), r.header("set-cookie")), (200, &b"new"[..], None), "{extra}");
                assert_eq!(told(&get(p, "/a", "")), is(200, "new", "MISS"), "{extra}: the old one has gone");
            })
            .await;
            assert_eq!(b.asked(), 4, "{extra}");
        }
    });
}

/// A change that we hear of ends old answers, also for a request that waits with one.
#[test]
fn a_change_ends_old_answers() {
    rt::block_on(async {
        let b = origin(|head, n| match n {
            _ if head.starts_with("POST") => vec![answer("200 OK", "", b"")],
            0 => vec![answer("200 OK", "cache-control: max-age=1\r\netag: \"1\"\r\n", b"old")],
            _ => vec![Step::Wait(500), answer("503 Bad", "", b"trouble")],
        });
        let p = proxy(&site(b.addr, ", stale: { if_error: 1h, after: 5s }", ""), HttpOptions::default());
        client(move || assert_eq!(get(p, "/a", "").status, 200)).await;
        grow_old().await;
        client(move || {
            let waits = std::thread::spawn(move || get(p, "/a", "").status);
            std::thread::sleep(Duration::from_millis(200));
            assert_eq!(one(p, b"POST /a HTTP/1.1\r\nHost: a.test\r\nContent-Length: 0\r\n\r\n").unwrap().status, 200);
            assert_eq!(waits.join().unwrap(), 503);
            assert_eq!(get(p, "/a", "").status, 503);
        })
        .await;
    });
}

/// What was asked for with a login, or is for a reload, has nothing to do with old answers.
#[test]
fn who_wants_it_from_the_server_gets_it_from_the_server() {
    rt::block_on(async {
        let b = once_good(|_| vec![answer("503 Bad", "", b"trouble")]);
        let p = proxy(&site(b.addr, ", stale: { if_error: 1h, while_revalidate: 1h }", ""), HttpOptions::default());
        client(move || assert_eq!(get(p, "/a", "").status, 200)).await;
        grow_old().await;
        client(move || {
            for fields in ["Authorization: Basic eDp5\r\n", "Cache-Control: no-cache\r\n", "If-Match: \"1\"\r\n"] {
                assert_eq!(told(&get(p, "/a", fields)), is(503, "trouble", "BYPASS"), "{fields}");
            }
            assert_eq!(told(&get(p, "/a", "")), is(200, "old /a", "UPDATING"));
        })
        .await;
    });
}
