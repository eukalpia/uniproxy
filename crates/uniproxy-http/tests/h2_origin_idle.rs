//! How long a shared HTTP/2 connection to a server may be without a request: from the end of the
//! last one, not from the day it was opened.

use std::time::Duration;

use crate::support;

use support::h2c::Client;
use support::h2s::h2_backend;
use support::*;
use uniproxy_h2conn::Event;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";

/// The stream of a request that has ended.
fn ended(ev: Option<&Event>) -> Option<u32> {
    match ev? {
        Event::Request { stream, end_stream: true, .. } | Event::Data { stream, end_stream: true, .. } | Event::Trailers { stream, .. } => Some(*stream),
        _ => None,
    }
}

#[test]
fn a_connection_whose_answer_still_goes_out_is_not_idle() {
    rt::block_on(async {
        let b = h2_backend(|c, ev| {
            if let Some(id) = ended(ev) {
                c.answer(id, &[b'x'; 40_000]);
            }
        });
        let yaml = format!("bandwidth: {{ slow: {{ download: 20000b/s }} }}\nsites:\n  a.test:\n    to: \"h2c://{}\"\n    health: off\n    bandwidth: slow\n    pool_purge_delay: 300ms\n", b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        let (first, second) = client(move || (one(p, GET).unwrap(), one(p, GET).unwrap())).await;
        assert_eq!((first.body.len(), second.body.len()), (40_000, 40_000));
        assert_eq!(b.connections.get(), 1, "the server has done its part long ago, and the client has not got it yet");
    });
}

#[test]
fn a_connection_that_has_just_answered_is_not_idle() {
    rt::block_on(async {
        let b = h2_backend(|c, ev| {
            if let Some(id) = ended(ev) {
                c.answer(id, b"ok");
            }
        });
        let yaml = format!("sites:\n  a.test:\n    to: \"h2c://{}\"\n    health: off\n    pool_purge_delay: 1s\n", b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        let (first, second) = client(move || {
            // A request that takes longer than the idle limit: its connection is old when it ends.
            let mut c = Client::connect(p);
            let s = c.head("POST", "a.test", "/", &[], false);
            c.data(s, b"first", false);
            std::thread::sleep(Duration::from_millis(1500));
            c.data(s, b"", true);
            let first = c.read(s).status;
            std::thread::sleep(Duration::from_millis(600));
            (first, one(p, GET).unwrap().status)
        })
        .await;
        assert_eq!((first, second), (200, 200));
        assert_eq!(b.connections.get(), 1, "the second request must find the connection that was used");
    });
}
