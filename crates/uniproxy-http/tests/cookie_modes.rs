//! Cookie `rewrite`, `prefix` and `preserve` (HAProxy `cookie ... rewrite|prefix`, `preserve`).

use crate::support;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

fn opts() -> HttpOptions {
    HttpOptions::default()
}

/// A backend that answers with its own `Set-Cookie`.
fn cookie_backend(set_cookie: &'static str, body: &'static str) -> Vec<u8> {
    format!("HTTP/1.1 200 OK\r\nset-cookie: {set_cookie}\r\ncontent-length: {}\r\n\r\n{body}", body.len()).into_bytes()
}

fn two(b0: std::net::SocketAddr, b1: std::net::SocketAddr, cookie_block: &str) -> String {
    format!(
        "sites:\n  a.test:\n    to:\n      - addr: \"{b0}\"\n        cookie: s0\n      - addr: \"{b1}\"\n        cookie: s1\n    balance: first\n    health: off\n    cookie: {{ {cookie_block} }}\n"
    )
}

#[test]
fn prefix_mode_puts_the_server_id_in_front_and_strips_it_from_requests() {
    rt::block_on(async {
        let b0 = backend(|_| cookie_backend("JSESSIONID=abc; path=/", "b0"));
        let b1 = backend(|_| ok("b1"));
        let p = proxy(&two(b0.addr, b1.addr, "name: JSESSIONID, mode: prefix"), opts());
        let (first, second) = client(move || {
            (
                one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap(),
                one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\nCookie: JSESSIONID=s1~xyz\r\n\r\n").unwrap(),
            )
        })
        .await;
        assert_eq!(first.header("set-cookie").as_deref(), Some("JSESSIONID=s0~abc; path=/"));
        assert_eq!(second.body, b"b1", "the prefix names the server");
        assert_eq!(b1.seen.borrow()[0].header("cookie").as_deref(), Some("JSESSIONID=xyz"), "the prefix is stripped");
    });
}

#[test]
fn rewrite_mode_replaces_the_server_cookie_value_with_the_server_id() {
    rt::block_on(async {
        let b0 = backend(|_| cookie_backend("SRV=orig; path=/", "b0"));
        let b1 = backend(|_| ok("b1"));
        let p = proxy(&two(b0.addr, b1.addr, "name: SRV, mode: rewrite"), opts());
        let (first, second) = client(move || {
            (
                one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap(),
                one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\nCookie: SRV=s1\r\n\r\n").unwrap(),
            )
        })
        .await;
        assert_eq!(first.header("set-cookie").as_deref(), Some("SRV=s0; path=/"));
        assert_eq!(second.body, b"b1");
    });
}

#[test]
fn preserve_leaves_a_cookie_the_server_sets_itself() {
    rt::block_on(async {
        let b0 = backend(|_| cookie_backend("SRV=custom; path=/", "b0"));
        let b1 = backend(|_| ok("b1"));
        let p = proxy(&two(b0.addr, b1.addr, "name: SRV, preserve: true"), opts());
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        let sets = r.head.to_ascii_lowercase().matches("set-cookie:").count();
        assert_eq!(sets, 1, "UniProxy adds no cookie of its own: {}", r.head);
        assert_eq!(r.header("set-cookie").as_deref(), Some("SRV=custom; path=/"));
    });
}

/// Where ours is inserted, that of the server with the same name goes, also when none is due.
#[test]
fn insert_mode_takes_out_a_cookie_of_the_server_with_its_name() {
    rt::block_on(async {
        let b0 = backend(|_| cookie_backend("SRV=custom; path=/\r\nset-cookie: other=1", "b0"));
        let b1 = backend(|_| ok("b1"));
        let p = proxy(&two(b0.addr, b1.addr, "name: SRV"), opts());
        let ask = |cookie: &'static str| client(move || one(p, format!("GET / HTTP/1.1\r\nHost: a.test\r\n{cookie}\r\n").as_bytes()).unwrap().head);
        let sets = |head: String| head.lines().filter(|l| l.to_ascii_lowercase().starts_with("set-cookie:")).map(|l| l[12..].to_string()).collect::<Vec<_>>();
        assert_eq!(sets(ask("").await), ["other=1", "SRV=s0; path=/"]);
        assert_eq!(sets(ask("Cookie: SRV=s0\r\n").await), ["other=1"]);
    });
}

/// The last two letters of `%tsc`: what the client's cookie was, and what became of that of the response
/// (HAProxy 8.5).
#[test]
fn the_log_tells_what_became_of_the_persistence_cookie() {
    let lines = |cookie: &str, more: &str, answer: &'static str, asked: &'static [&'static str]| {
        let (b0, b1) = (answering(answer.as_bytes()), answering(answer.as_bytes()));
        let rest = format!(
            "    to:\n      - {{ addr: \"{b0}\", cookie: s0, name: a }}\n      - {{ addr: \"{b1}\", cookie: s1, name: b }}\n    balance: first\n    health: off\n    cookie: {{ {cookie} }}\n{more}"
        );
        log_lines("%tsc", &rest, asked.len(), move |p| {
            for c in asked {
                one(p, format!("GET / HTTP/1.1\r\nHost: a.test\r\n{c}Connection: close\r\n\r\n").as_bytes()).unwrap();
            }
        })
    };
    const PLAIN: &str = "HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
    const OWN: &str = "HTTP/1.1 200 OK\r\nset-cookie: SRV=x\r\ncontent-length: 0\r\n\r\n";
    let asked = &["", "Cookie: SRV=s1\r\n", "Cookie: SRV=s9\r\n", "Cookie: SRV=\r\n"];
    assert_eq!(lines("name: SRV", "", PLAIN, asked), ["--NI", "--VN", "--II", "--II"]);
    assert_eq!(lines("name: SRV", "", OWN, asked), ["--NI", "--VD", "--II", "--II"]);
    assert_eq!(lines("name: SRV, preserve: true", "", OWN, &asked[..2]), ["--NP", "--VP"]);
    assert_eq!(lines("name: SRV, mode: rewrite", "", OWN, &asked[..2]), ["--NR", "--VR"]);
    // Dates of long ago, and one that is renewed.
    let old = &["Cookie: SRV=s1|AAAAB\r\n", "Cookie: SRV=s1\r\n"];
    assert_eq!(lines("name: SRV, maxidle: 60s", "", PLAIN, old), ["--EI", "--VU"]);
    assert_eq!(lines("name: SRV, maxlife: 60s", "", PLAIN, &["Cookie: SRV=s1|AAAAB|AAAAB\r\n"]), ["--OI"]);
    assert_eq!(lines("name: SRV", "    use_server: [a]\n", PLAIN, &asked[1..2]), ["--UI"]);
    assert_eq!(lines("name: SRV", "    ignore_persist: [\"if { path / }\"]\n", PLAIN, &asked[..2]), ["--NN", "--UN"]);
}
