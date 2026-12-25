//! How a FastCGI request ends: an END_REQUEST that does not say REQUEST_COMPLETE is an error, and
//! the connection to that application is not used for the next request (FastCGI 1.0 section 5.5,
//! HAProxy mux_fcgi.c).

use std::io::Write;
use std::net::SocketAddr;

use crate::support;

use support::fcgi::{app, end, stdout};
use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

const GET: &str = "GET /index.php HTTP/1.1\r\nHost: a.test\r\n\r\n";

fn site(apps: &[SocketAddr]) -> String {
    let to: Vec<String> = apps.iter().map(|a| format!("\"{a}\"")).collect();
    format!("sites:\n  a.test:\n    to: [{}]\n    fastcgi:\n      docroot: /srv/www\n", to.join(", "))
}

/// The answer to one request on a connection of its own.
fn ask(yaml: String, request: &'static str) -> Option<Resp> {
    rt::block_on(async move {
        let p = proxy(&yaml, HttpOptions::default());
        client(move || {
            let mut s = connect(p);
            s.write_all(request.as_bytes()).ok()?;
            read_resp(&mut s, &mut Vec::new(), false)
        })
        .await
    })
}

/// An application that writes a whole answer with a length, and then ends the request with the
/// protocol status `status` instead of REQUEST_COMPLETE. The answer is not a good one, and the
/// application is not asked again on the connection that it was on.
#[test]
fn a_request_that_the_application_gave_up_is_no_answer_and_its_connection_is_dropped() {
    for status in [1u8, 2, 3, 9] {
        let bytes = [stdout(b"Content-Length: 5\r\n\r\nhello"), end(status)].concat();
        let a = app(move |_| bytes.clone());
        let first = ask(site(&[a.addr]), GET);
        let second = ask(site(&[a.addr]), GET);
        let shown = |r: &Option<Resp>| r.as_ref().map(|r| (r.status, r.body.len()));
        assert_ne!(shown(&first), Some((200, 5)), "status {status}");
        assert_ne!(shown(&second), Some((200, 5)), "status {status}");
        assert_eq!(a.connections(), 2, "status {status}");
    }
}
