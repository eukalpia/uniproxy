//! A request head that stops half way: HAProxy answers 408 and logs `cR` once the first byte of a
//! request is in (`timeout http-request`); a connection where nothing has come is only closed
//! (`timeout http-keep-alive`).

use std::io::Write;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::support;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";

fn site(b: SocketAddr) -> String {
    format!("limits: {{ header_timeout: 300ms, keepalive_timeout: 300ms }}\nsites:\n  a.test:\n    to: [\"{b}\"]\n    health: off\n")
}

/// A head that has begun on a connection that was kept for the next request.
#[test]
fn a_head_that_stalls_on_a_kept_connection_is_a_408() {
    let statuses = rt::block_on(async move {
        let b = backend(|_| ok("hi"));
        let p = proxy(&site(b.addr), HttpOptions::default());
        client(move || {
            let mut c = connect(p);
            let mut pending = Vec::new();
            c.write_all(GET).unwrap();
            let first = read_resp(&mut c, &mut pending, false).unwrap().status;
            c.write_all(b"GET /next HTTP/1.1\r\nHo").unwrap();
            let second = read_resp(&mut c, &mut pending, false).map(|r| r.status);
            (first, second)
        })
        .await
    });
    assert_eq!(statuses, (200, Some(408)));
}

/// Nothing has come on a kept connection: it is closed without an answer.
#[test]
fn a_kept_connection_that_stays_silent_is_only_closed() {
    let (first, after) = rt::block_on(async move {
        let b = backend(|_| ok("hi"));
        let p = proxy(&site(b.addr), HttpOptions::default());
        client(move || {
            let mut c = connect(p);
            let mut pending = Vec::new();
            c.write_all(GET).unwrap();
            let first = read_resp(&mut c, &mut pending, false).unwrap().status;
            (first, read_resp(&mut c, &mut pending, false).map(|r| r.status))
        })
        .await
    });
    assert_eq!((first, after), (200, None));
}

/// A site whose heads have `head` to come, and whose connections may rest for `rest`.
fn site_that_waits(b: SocketAddr, head: &str, rest: &str) -> String {
    format!("limits: {{ header_timeout: {head}, keepalive_timeout: {rest} }}\nsites:\n  a.test:\n    to: [\"{b}\"]\n    health: off\n")
}

/// After a first answer: `parts`, each after a pause, and the status of what comes back, with the time that it took
/// since the first of them.
fn in_parts(p: SocketAddr, parts: &[(u64, &str)]) -> (Option<u16>, Duration) {
    let (mut c, mut pending) = (connect(p), Vec::new());
    c.write_all(GET).unwrap();
    assert_eq!(read_resp(&mut c, &mut pending, false).unwrap().status, 200);
    let mut since = None;
    for (pause, part) in parts {
        std::thread::sleep(Duration::from_millis(*pause));
        since.get_or_insert_with(Instant::now);
        // (It may be over already.)
        let _ = c.write_all(part.as_bytes());
    }
    let status = read_resp(&mut c, &mut pending, false).map(|r| r.status);
    (status, since.unwrap().elapsed())
}

/// The time for a head runs from its first byte, however long the connection may rest.
#[test]
fn a_head_that_has_begun_has_the_time_of_a_head_and_not_of_a_rest() {
    let outcomes = rt::block_on(async move {
        let b = backend(|_| ok("hi"));
        let p = proxy(&site_that_waits(b.addr, "400ms", "30s"), HttpOptions::default());
        client(move || {
            let trickle: Vec<(u64, &str)> = std::iter::once((0, "GET /slow HTTP/1.1\r\nHost: a.test\r\nX: ")).chain(std::iter::repeat_n((60, "x"), 15)).collect();
            // At once, after a while, and after so long that the connection has given up its buffer.
            [in_parts(p, &[(0, "GET / HT")]), in_parts(p, &[(300, "GET / HT")]), in_parts(p, &[(1300, "G")]), in_parts(p, &trickle)]
        })
        .await
    });
    for (status, took) in outcomes {
        assert_eq!(status, Some(408), "{took:?}");
        assert!((Duration::from_millis(350)..Duration::from_secs(3)).contains(&took), "{took:?}");
    }
}

/// A request that begins at the end of the rest has as much time as any other.
#[test]
fn a_head_that_begins_late_has_all_its_time() {
    let outcomes = rt::block_on(async move {
        let b = backend(|_| ok("hi"));
        let short = proxy(&site_that_waits(b.addr, "5s", "600ms"), HttpOptions::default());
        let long = proxy(&site_that_waits(b.addr, "5s", "1800ms"), HttpOptions::default());
        client(move || {
            let (first, rest) = ("GET / HTTP/1.1\r\nHo", "st: a.test\r\n\r\n");
            [in_parts(short, &[(400, first), (500, rest)]), in_parts(long, &[(1500, first), (700, rest)]), in_parts(long, &[(1500, "GET / HTTP/1.1\r\nHost: a.test\r\n\r\n")])]
        })
        .await
    });
    assert_eq!(outcomes.map(|(status, _)| status), [Some(200); 3]);
}

/// The first head has its time from the beginning of the connection, as before.
#[test]
fn the_first_head_has_its_time_from_the_beginning_of_the_connection() {
    let (status, took) = rt::block_on(async move {
        let b = backend(|_| ok("hi"));
        let p = proxy(&site_that_waits(b.addr, "1500ms", "30s"), HttpOptions::default());
        client(move || {
            let (mut c, since) = (connect(p), Instant::now());
            std::thread::sleep(Duration::from_millis(1200));
            c.write_all(b"GET / HT").unwrap();
            (read_resp(&mut c, &mut Vec::new(), false).map(|r| r.status), since.elapsed())
        })
        .await
    });
    assert_eq!(status, Some(408));
    assert!(took < Duration::from_millis(2300), "{took:?}");
}
