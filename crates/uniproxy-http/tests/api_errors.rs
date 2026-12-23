//! `show errors` and `show startup-logs` over HTTP.

use std::io::Write;
use std::time::Duration;

use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

use crate::api_more::{TOKEN, api, with_rig};
use crate::support::*;

#[test]
fn show_errors_dumps_the_last_bad_request_without_its_credentials() {
    let (shown, denied) = with_rig(|r| {
        let mut c = connect(r.front);
        let me = c.local_addr().unwrap();
        c.write_all(b"GET /x HTTP/1.1\r\nHost: a.test\r\nCookie: session=s3cret\r\nBad name: x\r\n\r\n").unwrap();
        assert_eq!(read_resp(&mut c, &mut Vec::new(), false).unwrap().status, 400);
        let shown = api(r.admin, "show errors http request", Some(TOKEN));
        (shown.replace(&me.to_string(), "CLIENT"), api(r.admin, "show errors", None))
    });
    assert_eq!(denied, "Permission denied\n");
    let (first, rest) = shown.split_once('\n').unwrap();
    assert!(first.starts_with(">>> [") && first.ends_with("] proxy http : invalid request"), "{shown}");
    assert_eq!(
        rest,
        "      src CLIENT\n\
         \x20     request length 70 bytes, error at position 55: whitespace before colon in header\n\n\
         00000  GET /x HTTP/1.1\\r\\n\n\
         00017  Host: a.test\\r\\n\n\
         00031  Cookie:***************\\r\\n\n\
         00055  Bad name: x\\r\\n\n\
         00068  \\r\\n\n\n"
    );
}

#[test]
fn show_errors_has_the_last_bad_response_of_a_backend() {
    let server = answering(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab");
    let shown = rt::block_on(async move {
        let svc = service(&format!("sites:\n  bad.test:\n    to: [\"{server}\"]\n    health: off\n"), HttpOptions::default());
        let (front, admin) = (front(&svc, None), admin_of(&svc, Some(TOKEN)));
        client(move || {
            assert_eq!(get_host(front, "bad.test"), Some(502));
            // The next one within a moment would not be kept.
            std::thread::sleep(Duration::from_millis(20));
            api(admin, "show errors bad.test response", Some(TOKEN))
        })
        .await
    });
    assert!(shown.contains("proxy bad.test : invalid response\n      src 127.0.0.1:"), "{shown}");
    assert!(shown.contains(&format!(", server {server}\n")) && shown.contains("Content-Length: 2"), "{shown}");
}

#[test]
fn show_startup_logs_gives_what_was_told_before_the_start_was_marked_done() {
    // The lines are kept until `mark_serving`; this test runs before any process marks it.
    uniproxy_rt::note!("startup-marker-for-the-api-test");
    let out = with_rig(|r| api(r.admin, "show startup-logs", Some(TOKEN)));
    assert!(out.contains("startup-marker-for-the-api-test"), "{out}");
    assert!(out.len() <= 64 * 1024 + 64, "the startup log is bounded: {}", out.len());
}
