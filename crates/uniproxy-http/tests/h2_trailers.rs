//! Trailers of a chunked upload that goes on to an HTTP/2 server: as many as the limit of fields
//! allows, whatever the size of the request head is.

use std::io::Write;
use std::time::Duration;

use crate::support;

use support::h2s::h2_backend;
use support::*;
use uniproxy_h2conn::Event;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

/// The stream of a request that has ended.
fn ended(ev: Option<&Event>) -> Option<u32> {
    match ev? {
        Event::Request { stream, end_stream: true, .. } | Event::Data { stream, end_stream: true, .. } | Event::Trailers { stream, .. } => Some(*stream),
        _ => None,
    }
}

#[test]
fn trailers_are_not_counted_against_the_lines_of_the_head() {
    rt::block_on(async {
        let b = h2_backend(|c, ev| {
            if let Some(id) = ended(ev) {
                c.answer(id, b"ok");
            }
        });
        let yaml = format!("sites:\n  a.test:\n    to: \"h2c://{}\"\n", b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        // The head has four lines, and six trailer fields come after it: the limit of fields is 101.
        // The body comes in pieces, so that its framing is read after the head went on.
        let status = client(move || {
            let mut c = connect(p);
            c.write_all(b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n").unwrap();
            std::thread::sleep(Duration::from_millis(100));
            c.write_all(b"0\r\nx-a: 1\r\nx-b: 2\r\nx-c: 3\r\nx-d: 4\r\nx-e: 5\r\nx-f: 6\r\n\r\n").unwrap();
            read_resp(&mut c, &mut Vec::new(), false).unwrap().status
        })
        .await;
        assert_eq!(status, 200);
        let seen = &b.seen.borrow()[0];
        assert_eq!(seen.trailers.len(), 6);
    });
}
