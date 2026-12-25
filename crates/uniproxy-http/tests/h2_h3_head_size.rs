//! The size of a head from an HTTP/2 or HTTP/3 client is the size HTTP/1.1 would write it with
//! (`limits.max_header`): a larger one is answered 431 on its stream, and no server sees it.

use crate::support;

use support::front3::front3;
use support::h2c::Client as H2;
use support::h3c::Client as H3;
use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_quic::Settings;
use uniproxy_rt as rt;

/// The limit of the head in bytes, with a site behind it.
fn yaml(server: std::net::SocketAddr) -> String {
    format!("limits: {{ max_header: 16k }}\nsites:\n{}", site("a.test", server))
}

/// Fields that make the head `size` bytes long, as HTTP/1.1 writes it. The request line is 16
/// bytes, `host: a.test` with its CRLF 14, the blank line 2, and each field `x-N: ` and CRLF 7 more
/// than its value.
fn fields_for(size: usize) -> Vec<(String, String)> {
    in_parts(size, 4)
}

fn in_parts(size: usize, parts: usize) -> Vec<(String, String)> {
    let rest = size - 32 - parts * 7;
    (0..parts)
        .map(|i| {
            let n = rest / parts + if i == parts - 1 { rest % parts } else { 0 };
            (format!("x-{i}"), "a".repeat(n))
        })
        .collect()
}

fn borrowed(fields: &[(String, String)]) -> Vec<(&str, &str)> {
    fields.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect()
}

#[test]
fn a_head_of_http2_that_is_too_large_for_http1_is_431() {
    rt::block_on(async {
        let b = backend(|_| ok("fine"));
        let p = proxy(&yaml(b.addr), HttpOptions::default());
        let (big, fits) = client(move || {
            let mut c = H2::connect(p);
            let big = fields_for(16 * 1024);
            let id = c.send("GET", "a.test", "/", &borrowed(&big), None);
            let big = c.read(id).status;
            let fits = fields_for(15 * 1024);
            let id = c.send("GET", "a.test", "/", &borrowed(&fits), None);
            (big, c.read(id).status)
        })
        .await;
        assert_eq!((big, fits), (431, 200));
        assert_eq!(b.seen.borrow().len(), 1, "the large head is no request for the server");
    });
}

/// One field may take all the room: sites with large cookies have such, and the version of HTTP makes no
/// difference.
#[test]
fn one_long_field_is_as_good_as_many() {
    rt::block_on(async {
        let b = backend(|_| ok("fine"));
        let svc = service(&yaml(b.addr), HttpOptions::default());
        let (over_tcp, over_quic) = (proxy(&yaml(b.addr), HttpOptions::default()), front3(&svc, &["a.test"], None, Settings::default()));
        let long = in_parts(15 * 1024, 1);
        let line = format!("GET / HTTP/1.1\r\nhost: a.test\r\n{}: {}\r\n\r\n", long[0].0, long[0].1);
        let of_tcp = client(move || {
            let mut c = H2::connect(over_tcp);
            let id = c.send("GET", "a.test", "/", &borrowed(&in_parts(15 * 1024, 1)), None);
            (one(over_tcp, line.as_bytes()).unwrap().status, c.read(id).status)
        })
        .await;
        let c = H3::connect(over_quic, "a.test").await;
        assert_eq!((of_tcp, c.read(c.send("GET", "a.test", "/", &borrowed(&long), None)).await.status), ((200, 200), 200));
    });
}

#[test]
fn a_head_of_http3_that_is_too_large_for_http1_is_431() {
    rt::block_on(async {
        let b = backend(|_| ok("fine"));
        let addr = front3(&service(&yaml(b.addr), HttpOptions::default()), &["a.test"], None, Settings::default());
        let c = H3::connect(addr, "a.test").await;
        let big = fields_for(16 * 1024);
        let big = c.read(c.send("GET", "a.test", "/", &borrowed(&big), None)).await;
        let fits = fields_for(15 * 1024);
        let fits = c.read(c.send("GET", "a.test", "/", &borrowed(&fits), None)).await;
        assert_eq!((big.status, fits.status), (431, 200));
        assert_eq!(b.seen.borrow().len(), 1, "the large head is no request for the server");
    });
}

