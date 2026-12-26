//! The messages that the proxy makes itself are not limited by the limits for what clients send:
//! a redirect or a rule's field that is longer than 8 KiB goes out whole.

use crate::support;

use std::fs;
use std::path::PathBuf;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

/// Sends `req` (which asks to close) and returns everything the proxy writes. The helpers that read
/// responses refuse fields longer than 8 KiB, which is what these tests are about.
fn raw(addr: std::net::SocketAddr, req: &str) -> Vec<u8> {
    use std::io::{Read, Write};
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    out
}

/// The head of a raw response, as text (the field values are plain ASCII here).
fn head_of(resp: &[u8]) -> String {
    let end = resp.windows(4).position(|w| w == b"\r\n\r\n").map_or(resp.len(), |i| i + 4);
    String::from_utf8_lossy(&resp[..end]).into_owned()
}

/// A directory of the test's own, with a directory `d` in it, removed at the end.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("uniproxy-limits-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("www/d")).unwrap();
        fs::write(dir.join("www/d/index.html"), b"d").unwrap();
        Dir(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_redirect_to_a_directory_whose_location_is_long_is_answered() {
    let dir = Dir::new("location");
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let yaml = format!("sites:\n  a.test:\n    files: {{ root: {} }}\n    to: [\"{}\"]\n", dir.0.join("www").display(), b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        // Escaped in the Location, the query is longer than a field may be in this proxy's reading.
        let query = "{".repeat(3_000);
        let resp = client(move || raw(p, &format!("GET /d?{query} HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n"))).await;
        let head = head_of(&resp);
        assert!(head.starts_with("HTTP/1.1 308 "), "{:.40}", head);
        let location = head.lines().find_map(|l| l.strip_prefix("location: ")).unwrap_or("");
        assert!(location.starts_with("/d/?") && location.len() > 8_192, "{}", location.len());
    });
}

#[test]
fn a_redirect_with_a_location_longer_than_8_kib_gets_the_after_response_rules() {
    rt::block_on(async {
        let to = format!("https://c.test/{}", "x".repeat(9_000));
        let yaml = format!(
            "sites:\n  a.test:\n    http_after_response:\n      - \"set-header X-After yes\"\n    routes:\n      - redirect: {{ to: \"{to}\" }}\n"
        );
        let p = proxy(&yaml, HttpOptions::default());
        let resp = client(move || raw(p, "GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n")).await;
        let head = head_of(&resp);
        assert!(head.starts_with("HTTP/1.1 302 "), "{:.40}", head);
        assert!(head.contains(&format!("\r\nlocation: {to}\r\n")), "the Location goes out whole");
        assert!(head.contains("\r\nX-After: yes\r\n"), "the rule's field is there: {}", head.len());
    });
}

/// Who stands between an HTTP/1.0 client and us may not see the body of a GET, and take it for a
/// request. HTTP/1.1 is clear about it, and so is a POST of either.
#[test]
fn a_get_of_http10_with_a_body_is_refused_unless_it_is_allowed() {
    let (b, _) = counting_backend(std::time::Duration::ZERO);
    let ask = |limits: &str| {
        let yaml = format!("{limits}\nsites:\n  a.test:\n    to: [\"{b}\"]\n");
        rt::block_on(async move {
            let p = proxy(&yaml, HttpOptions::default());
            client(move || {
                let of = |method: &str, version: &str, length: usize| {
                    one(p, format!("{method} / HTTP/{version}\r\nHost: a.test\r\nContent-Length: {length}\r\n\r\n{}", "x".repeat(length)).as_bytes()).unwrap().status
                };
                [of("GET", "1.0", 5), of("DELETE", "1.0", 5), of("GET", "1.0", 0), of("GET", "1.1", 5), of("POST", "1.0", 5)]
            })
            .await
        })
    };
    assert_eq!(ask(""), [413, 413, 200, 200, 200]);
    assert_eq!(ask("limits: { http10_payload: true }"), [200; 5]);
}
