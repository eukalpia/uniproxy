#![no_main]

use std::net::SocketAddr;

use libfuzzer_sys::fuzz_target;
use uniproxy_fcgi::{Application, Header, HttpVersion, Request, RequestId, write_params};

fuzz_target!(|data: &[u8]| {
    // Split the input into a few fields: method, target, a header name and value, a path, an extra.
    let parts: Vec<&[u8]> = data.split(|&b| b == 0).collect();
    let field = |i: usize| parts.get(i).copied().unwrap_or(b"");
    let (method, target, name, value) = (field(0), field(1), field(2), field(3));
    let (path, extra_name, extra_value) = (field(4), field(5), field(6));
    let headers = [Header { name, value }, Header { name: b"X_Foo", value: target }];
    let pass: [&[u8]; 1] = [name];
    let app = Application { docroot: b"/srv", index: b"index.php", pass_headers: &pass };
    let extra = [(extra_name, extra_value)];
    let req = Request {
        method,
        target,
        version: HttpVersion::Http11,
        headers: &headers,
        client: "192.0.2.9:1".parse::<SocketAddr>().expect("addr"),
        server: "192.0.2.1:443".parse().ok(),
        tls: true,
        content_length: 7,
        remote_user: None,
        path,
        split: None,
        extra: &extra,
    };
    let mut out = Vec::new();
    let id = RequestId::new(1).expect("non-zero");
    if write_params(&mut out, id, &app, &req).is_err() {
        assert!(out.is_empty(), "a refused request leaves nothing behind");
    }
});
