//! Error pages over real sockets (HTTP/1.1): built-in pages, `errorfile`, `errorfiles`,
//! `errorloc` / `errorloc303`, and `deny ... errorfile`.

use crate::support;

use std::path::PathBuf;

use support::*;
use uniproxy_http::{HttpOptions, HttpService};
use uniproxy_rt as rt;

const BUILTIN_404_BODY: &str = "<html><body><h1>404 Not Found</h1>\nThe resource could not be found.\n</body></html>\n";

/// A file under the test's own target directory (never the system temp dir).
fn write_file(name: &str, content: &[u8]) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("error_pages");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    std::fs::write(&path, content).unwrap();
    path
}

/// An address where nothing listens: the system gives port 1 to nobody, not to a test that runs at
/// the same time either.
fn dead_backend() -> std::net::SocketAddr {
    ([127, 0, 0, 1], 1).into()
}

fn yaml_site(backend: std::net::SocketAddr, extra: &str) -> String {
    format!("sites:\n  a.test:\n    to: [\"{backend}\"]\n{extra}")
}

#[test]
fn generated_404_is_the_haproxy_page() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let p = proxy(&yaml_site(b.addr, ""), HttpOptions::default());
        // A host that routes nowhere: the proxy answers 404 itself.
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: nope.test\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 404);
        assert_eq!(r.body, BUILTIN_404_BODY.as_bytes());
        assert_eq!(r.header("content-length").as_deref(), Some("83"));
        assert_eq!(r.header("cache-control").as_deref(), Some("no-cache"));
    });
}

#[test]
fn errorfile_answers_a_deny_of_the_site() {
    rt::block_on(async {
        let file = write_file("deny403.http", b"HTTP/1.1 403 Forbidden\r\nContent-length: 7\r\nContent-Type: text/plain\r\n\r\ndenied\n");
        let b = backend(|_| ok("x"));
        let cfg = format!(
            "http_errors:\n  gen:\n    403: {f}\nsites:\n  a.test:\n    to: [\"{be}\"]\n    errorfiles: gen\n    http_request:\n      - \"deny status 403 if {{ path /gone }}\"\n",
            f = file.display(),
            be = b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let r = client(move || one(p, b"GET /gone HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 403);
        assert_eq!(r.body, b"denied\n");
        assert_eq!(r.header("content-type").as_deref(), Some("text/plain"));
        assert_eq!(b.seen.borrow().len(), 0);
    });
}

#[test]
fn inline_errors_override_the_imported_section() {
    rt::block_on(async {
        let section = write_file("section404.http", b"HTTP/1.1 404 Not Found\r\nContent-length: 8\r\n\r\nsection\n");
        let inline = write_file("inline404.http", b"HTTP/1.1 404 Not Found\r\nContent-length: 7\r\n\r\ninline\n");
        let b = backend(|_| ok("x"));
        let cfg = format!(
            "http_errors:\n  gen:\n    404: {s}\nsites:\n  a.test:\n    to: [\"{be}\"]\n    errorfiles: gen\n    errors:\n      404: {i}\n    http_request:\n      - \"deny status 404 if {{ path /gone }}\"\n",
            s = section.display(),
            i = inline.display(),
            be = b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let r = client(move || one(p, b"GET /gone HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(r.body, b"inline\n");
    });
}

#[test]
fn deny_with_its_own_errorfile_wins_over_the_site_default() {
    rt::block_on(async {
        let own = write_file("own429.http", b"HTTP/1.1 429 Too Many Requests\r\nContent-length: 4\r\n\r\nslow");
        let b = backend(|_| ok("x"));
        let cfg = format!(
            "sites:\n  a.test:\n    to: [\"{be}\"]\n    http_request:\n      - \"deny status 429 errorfile {f} if {{ path /slow }}\"\n",
            be = b.addr,
            f = own.display()
        );
        let p = proxy(&cfg, HttpOptions::default());
        let r = client(move || one(p, b"GET /slow HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 429);
        assert_eq!(r.body, b"slow");
    });
}

#[test]
fn errorloc303_redirects_a_generated_503() {
    rt::block_on(async {
        let dead = dead_backend();
        let cfg = format!(
            "sites:\n  a.test:\n    to: [\"{dead}\"]\n    errors:\n      503:\n        loc: /maint\n        code: 303\n"
        );
        let p = proxy(&cfg, HttpOptions::default());
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 303);
        assert_eq!(r.header("location").as_deref(), Some("/maint"));
        assert_eq!(r.header("content-length").as_deref(), Some("0"));
    });
}

#[test]
fn errorloc_without_a_code_is_302() {
    rt::block_on(async {
        let dead = dead_backend();
        let cfg = format!("sites:\n  a.test:\n    to: [\"{dead}\"]\n    errors:\n      503:\n        loc: https://status.example/\n");
        let p = proxy(&cfg, HttpOptions::default());
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 302);
        assert_eq!(r.header("location").as_deref(), Some("https://status.example/"));
    });
}

#[test]
fn errorfile_for_a_generated_503_replaces_the_builtin_page() {
    rt::block_on(async {
        let file = write_file("gen503.http", b"HTTP/1.1 503 Service Unavailable\r\nContent-length: 5\r\n\r\ndown!");
        let dead = dead_backend();
        let cfg = format!("sites:\n  a.test:\n    to: [\"{dead}\"]\n    errors:\n      503: {}\n", file.display());
        let p = proxy(&cfg, HttpOptions::default());
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 503);
        assert_eq!(r.body, b"down!");
    });
}

#[test]
fn a_missing_or_invalid_errorfile_fails_the_build() {
    rt::block_on(async {
    let b = backend(|_| ok("x"));
    let bad = write_file("bad.http", b"this is not an HTTP response");
    for file in [PathBuf::from("/nonexistent/uniproxy/404.http"), bad] {
        let cfg = format!("sites:\n  a.test:\n    to: [\"{}\"]\n    errors:\n      404: {}\n", b.addr, file.display());
        let config = uniproxy_config::from_yaml(&cfg, "test.yaml").unwrap_or_else(|e| panic!("{e:?}"));
        let err = match HttpService::build(&config, HttpOptions::default(), |a| match a {
            uniproxy_config::model::Address::Ip(sa) => Ok(*sa),
            other => Err(format!("{other:?}")),
        }) {
            Ok(_) => panic!("built with {}", file.display()),
            Err(e) => e,
        };
        assert!(err.contains(&file.display().to_string()), "{err}");
    }
    });
}

/// A page of `http_errors` written as text (`http-error ... string`): the status line of the code,
/// its content type, its headers and its body, as a client gets it.
#[test]
fn a_text_page_answers_a_deny_with_its_headers_and_body() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let cfg = format!(
            "http_errors:\n  gen:\n    403: {{text: \"denied\\n\", content_type: text/plain, headers: {{x-page: one}}}}\nsites:\n  a.test:\n    to: [\"{be}\"]\n    errorfiles: gen\n    http_request:\n      - \"deny status 403 if {{ path /gone }}\"\n",
            be = b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let r = client(move || one(p, b"GET /gone HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 403);
        assert_eq!(r.body, b"denied\n");
        assert_eq!(r.header("content-type").as_deref(), Some("text/plain"));
        assert_eq!(r.header("x-page").as_deref(), Some("one"));
    });
}
