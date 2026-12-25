//! A request head that stops half way: HAProxy answers 408 and logs `cR` once the first byte of a
//! request is in (`timeout http-request`); a connection where nothing has come is only closed
//! (`timeout http-keep-alive`).

use std::io::Write;
use std::net::SocketAddr;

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
