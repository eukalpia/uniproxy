//! `observe: layer7`: what the traffic says of a server, without waiting for its next check.

use crate::support;

use std::time::Duration;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

/// The statuses that a client gets one after another while server `a`, watched as `check` says,
/// answers `first` and stays well for its checks; `b` takes over when `a` is down.
fn statuses(check: &str, first: &'static [u8]) -> Vec<u16> {
    rt::block_on(async {
        let a = backend(move |s| if s.head.starts_with("GET /up ") { ok("up") } else { first.to_vec() });
        let b = backend(|_| ok("from b"));
        let svc = service(
            &format!(
                "sites:\n  a.test:\n    health: {{ path: /up, every: 1h }}\n    retries: 0\n    to:\n      - {{ addr: \"{}\", check: {check} }}\n      - {{ addr: \"{}\", backup: true }}\n",
                a.addr, b.addr
            ),
            HttpOptions::default(),
        );
        check_servers(&svc);
        let p = front(&svc, None);
        client(move || {
            let get = || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap().status;
            // The observer starts with the first check, and is looked at every 25 ms.
            std::thread::sleep(Duration::from_millis(200));
            let first = [get(), get()];
            std::thread::sleep(Duration::from_millis(200));
            [first[0], first[1], get()].to_vec()
        })
        .await
    })
}

#[test]
fn a_server_that_answers_with_errors_is_marked_down() {
    let watched = "{ observe: layer7, error_limit: 2, on_error: mark-down }";
    assert_eq!(statuses(watched, b"HTTP/1.1 500 Oops\r\nContent-Length: 0\r\n\r\n"), [500, 500, 200]);
    // What is no response is worse.
    assert_eq!(statuses(watched, b"nonsense\r\n\r\n"), [502, 502, 200]);
}

#[test]
fn layer4_looks_at_connections_only() {
    let watched = "{ observe: layer4, error_limit: 2, on_error: mark-down }";
    assert_eq!(statuses(watched, b"nonsense\r\n\r\n"), [502, 502, 502]);
}
