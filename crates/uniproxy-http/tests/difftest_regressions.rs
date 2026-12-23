//! Cases found by differential testing against HAProxy (difftest/, 2026-11-25).

use crate::support;

use std::io::{Read, Write};
use std::time::Duration;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

/// difftest 501: `Expect: 100-continue` with an empty body must not wait for 100 or close
/// the connection; the pipelined request after it is served.
#[test]
fn expect_continue_with_empty_body_keeps_the_pipelined_request() {
    rt::block_on(async {
        let b = backend(|s| ok(&format!("{} {}", s.head.split(' ').next().unwrap(), s.head.split(' ').nth(1).unwrap())));
        let p = proxy(&format!("sites:\n{}", site("t.test", b.addr)), HttpOptions::default());
        let resps = client(move || {
            let mut s = connect(p);
            s.write_all(
                b"POST / HTTP/1.1\r\nHost: t.test\r\nExpect: 100-continue\r\nContent-Length: 0\r\n\r\nGET /second HTTP/1.1\r\nHost: t.test\r\n\r\n",
            )
            .unwrap();
            let mut pending = Vec::new();
            let a = read_resp(&mut s, &mut pending, false);
            let b = read_resp(&mut s, &mut pending, false);
            (a, b)
        })
        .await;
        let (a, b2) = (resps.0.expect("first"), resps.1.expect("second response was dropped"));
        assert_eq!(a.status, 200);
        assert_eq!(b2.body, b"GET /second");
        assert_eq!(b.seen.borrow().len(), 2);
    });
}

/// difftest 524: bytes pipelined after an Upgrade request are refused, not forwarded
/// (after a 101 they would be tunnelled past every rule).
#[test]
fn data_pipelined_after_an_upgrade_request_is_refused() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let p = proxy(&format!("sites:\n{}", site("t.test", b.addr)), HttpOptions::default());
        let r = client(move || {
            let mut s = connect(p);
            s.write_all(
                b"GET / HTTP/1.1\r\nHost: t.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: t.test\r\n\r\n",
            )
            .unwrap();
            let mut pending = Vec::new();
            let r = read_resp(&mut s, &mut pending, false);
            s.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
            let mut rest = [0u8; 256];
            let more = matches!(s.read(&mut rest), Ok(n) if n > 0);
            (r, more)
        })
        .await;
        assert_eq!(r.0.expect("response").status, 400);
        assert!(!r.1, "nothing more after the 400");
        assert_eq!(b.seen.borrow().len(), 0, "the backend saw a request");
    });
}

/// difftest 499: a server that ignores `Expect` waits for the body; the proxy must not wait
/// for a 100 that never comes. Body already sent by the client goes on at once; a client
/// that waits gets its body forwarded after a short pause.
#[test]
fn expect_continue_does_not_deadlock_on_servers_that_ignore_it() {
    rt::block_on(async {
        let b = backend(|s| ok(&s.body.len().to_string()));
        let p = proxy(&format!("sites:\n{}", site("t.test", b.addr)), HttpOptions::default());
        let (eager, patient) = client(move || {
            let t = std::time::Instant::now();
            let eager = one(
                p,
                b"POST / HTTP/1.1\r\nHost: t.test\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            )
            .unwrap();
            assert!(t.elapsed() < Duration::from_millis(500), "waited for a 100 with the body already here");

            let mut s = connect(p);
            s.write_all(b"POST / HTTP/1.1\r\nHost: t.test\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n").unwrap();
            std::thread::sleep(Duration::from_millis(100));
            s.write_all(b"hello").unwrap();
            let mut pending = Vec::new();
            (eager, read_resp(&mut s, &mut pending, false).unwrap())
        })
        .await;
        assert_eq!(eager.body, b"5");
        assert_eq!(patient.body, b"5");
    });
}

/// difftest 546: a version there is not is the client's mistake. It was answered with the page
/// for 500, because HAProxy has none for 505.
#[test]
fn an_unknown_version_is_not_a_fault_of_the_proxy() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let p = proxy(&format!("sites:\n{}", site("t.test", b.addr)), HttpOptions::default());
        let (first, second) = client(move || {
            let mut s = connect(p);
            s.write_all(b"GET /a HTTP/1.1\r\nHost: t.test\r\n\r\nGET /b HTTP/1.2\r\nHost: t.test\r\n\r\n").unwrap();
            let mut pending = Vec::new();
            (read_resp(&mut s, &mut pending, false), read_resp(&mut s, &mut pending, false))
        })
        .await;
        assert_eq!((first.unwrap().status, second.unwrap().status), (200, 505));
        assert_eq!(b.seen.borrow().len(), 1, "the backend saw the second request");
    });
}
