//! Accept-Encoding negotiation: RFC 9110 12.5.3 (q-values, `*`, `identity`, case, whitespace)
//! plus the malformed-input rule: a malformed header means no compression, never a panic.

use crate::common;

use common::{Exchange, headers_of};
use uniproxy_compress::{Algo, Header, Policy, RequestHead, ResponseHead, negotiate};

fn pick(accept_encoding: &'static str) -> Option<Algo> {
    Exchange::ok()
        .accept_encoding(accept_encoding)
        .run(&Policy::default())
}

fn pick_with(policy: &Policy, accept_encoding: &'static str) -> Option<Algo> {
    Exchange::ok().accept_encoding(accept_encoding).run(policy)
}

#[test]
fn acceptable_codings_table() {
    // Default policy: algorithms [Brotli, Gzip] in that server preference order.
    let table: &[(&str, Option<Algo>)] = &[
        ("gzip", Some(Algo::Gzip)),
        ("br", Some(Algo::Brotli)),
        ("gzip, br", Some(Algo::Brotli)),
        ("br, gzip", Some(Algo::Brotli)),
        ("gzip;q=0.5, br;q=0.4", Some(Algo::Gzip)),
        ("gzip;q=0.4, br;q=0.5", Some(Algo::Brotli)),
        ("gzip;q=0, br", Some(Algo::Brotli)),
        ("br;q=0, gzip", Some(Algo::Gzip)),
        ("br;q=0, gzip;q=0", None),
        ("*", Some(Algo::Brotli)),
        ("*;q=0", None),
        ("*;q=0, gzip", Some(Algo::Gzip)),
        // A refused coding stays refused under `*`; HAProxy would pick brotli here.
        ("br;q=0, *", Some(Algo::Gzip)),
        ("*;q=0.1, gzip;q=0.2", Some(Algo::Gzip)),
        ("gzip;q=0.1, *;q=0.9", Some(Algo::Brotli)),
        ("gzip;q=0, *;q=0.9", Some(Algo::Brotli)),
        ("identity", None),
        ("identity, gzip", Some(Algo::Gzip)),
        ("identity;q=0", None),
        ("identity;q=0, gzip", Some(Algo::Gzip)),
        ("GZIP", Some(Algo::Gzip)),
        ("Gzip, BR", Some(Algo::Brotli)),
        ("x-gzip", Some(Algo::Gzip)),
        ("X-GZIP;q=0.3", Some(Algo::Gzip)),
        ("deflate", None),
        ("compress", None),
        ("bogus-coding", None),
        ("  gzip  ;  q=0.5  ,  br ; q=0.6 ", Some(Algo::Brotli)),
        ("gzip;Q=0.5, br;q=0.4", Some(Algo::Gzip)),
        ("gzip;q=1, br;q=1", Some(Algo::Brotli)),
        ("gzip;q=1.000, br;q=0.999", Some(Algo::Gzip)),
        ("gzip;q=1., br;q=0.5", Some(Algo::Gzip)),
        ("gzip;q=0., br;q=0.5", Some(Algo::Brotli)),
        ("gzip;q=0.5, gzip;q=0", Some(Algo::Gzip)),
        ("gzip;q=0, gzip;q=0.5", Some(Algo::Gzip)),
        ("gzip;q=0, br;q=0, *;q=0.5", None),
        ("", None),
        (",", None),
        (" , gzip , ", Some(Algo::Gzip)),
        (" ,, br ,", Some(Algo::Brotli)),
        ("\tgzip\t", Some(Algo::Gzip)),
    ];
    for (value, expected) in table {
        assert_eq!(pick(value), *expected, "Accept-Encoding: {value:?}");
    }
}

#[test]
fn malformed_accept_encoding_means_no_compression() {
    // Each of these is malformed somewhere in the header, so the whole header is ignored
    // even when another element would be acceptable.
    let malformed = [
        "gzip;q=2",
        "gzip;q=1.5",
        "gzip;q=-1",
        "gzip;q=.5",
        "gzip;q=0.1234",
        "gzip;q=0.001x",
        "gzip;q=abc",
        "gzip;q=",
        "gzip;q",
        "gzip q=0.5",
        "gzip;q=0.5;q=0.6",
        "gzip;q=0.5 x",
        "gzip;q=1e0",
        "gzip;foo=bar",
        "gzip;level=4",
        "gzi p",
        "gz\u{1}ip",
        "gzip, br;q=2, gzip",
        "br;q=1.0001",
        "gzip;;q=0.5",
        "gzip;q=0.5,;;",
        "\"gzip\"",
        "gzip/1.0",
    ];
    for value in malformed {
        assert_eq!(pick(value), None, "malformed Accept-Encoding: {value:?}");
        // Control: the same exchange with a well-formed value does compress.
        assert_eq!(pick("gzip"), Some(Algo::Gzip));
    }
}

#[test]
fn malformed_accept_encoding_in_second_line_poisons_the_header() {
    let mut ex = Exchange::ok();
    ex.req = vec![("Accept-Encoding", "br"), ("Accept-Encoding", "gzip;q=9")];
    assert_eq!(ex.run(&Policy::default()), None);
}

#[test]
fn several_accept_encoding_lines_are_combined() {
    let mut ex = Exchange::ok();
    ex.req = vec![("Accept-Encoding", "gzip;q=0"), ("Accept-Encoding", "br")];
    assert_eq!(ex.run(&Policy::default()), Some(Algo::Brotli));

    ex.req = vec![("Accept-Encoding", "gzip"), ("Accept-Encoding", "br;q=0")];
    assert_eq!(ex.run(&Policy::default()), Some(Algo::Gzip));
}

#[test]
fn duplicate_codings_use_the_highest_q() {
    assert_eq!(pick("br;q=0, br;q=0.5, gzip;q=0.4"), Some(Algo::Brotli));
    assert_eq!(pick("gzip;q=0.5, gzip;q=0, br;q=0.1"), Some(Algo::Gzip));
}

#[test]
fn explicit_coding_overrides_star() {
    assert_eq!(pick("*, br;q=0"), Some(Algo::Gzip));
    assert_eq!(pick("*;q=0.5, gzip;q=0.9"), Some(Algo::Gzip));
}

#[test]
fn policy_order_breaks_ties_and_restricts_algorithms() {
    let gzip_only = Policy {
        algorithms: vec![Algo::Gzip],
        ..Policy::default()
    };
    assert_eq!(pick_with(&gzip_only, "br, gzip"), Some(Algo::Gzip));
    assert_eq!(pick_with(&gzip_only, "br"), None);

    let none = Policy {
        algorithms: vec![],
        ..Policy::default()
    };
    assert_eq!(pick_with(&none, "gzip, br, *"), None);

    let deflate_first = Policy {
        algorithms: vec![Algo::Deflate, Algo::Gzip],
        ..Policy::default()
    };
    assert_eq!(
        pick_with(&deflate_first, "gzip, deflate"),
        Some(Algo::Deflate)
    );
    assert_eq!(
        pick_with(&deflate_first, "deflate;q=0, gzip"),
        Some(Algo::Gzip)
    );
    assert_eq!(
        pick_with(&deflate_first, "deflate;q=0.2, gzip;q=0.3"),
        Some(Algo::Gzip)
    );

    let brotli_then_gzip = Policy::default();
    assert_eq!(
        pick_with(&brotli_then_gzip, "br;q=0.5, gzip;q=0.6"),
        Some(Algo::Gzip)
    );
}

#[test]
fn non_utf8_accept_encoding_is_malformed() {
    let name = b"Accept-Encoding";
    let value = b"gzip\xff";
    let req_headers = [Header::new(name, value)];
    let resp_headers = [
        Header::new(b"Content-Type", b"text/html"),
        Header::new(b"Content-Length", b"4096"),
    ];
    let got = negotiate(
        &Policy::default(),
        &RequestHead {
            head: false,
            http11: true,
            headers: &req_headers,
        },
        &ResponseHead {
            status: 200,
            http11: true,
            headers: &resp_headers,
        },
    );
    assert_eq!(got, None);
    let _ = headers_of(&[]);
}
