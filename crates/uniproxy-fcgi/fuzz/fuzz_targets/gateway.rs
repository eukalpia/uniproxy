#![no_main]

use libfuzzer_sys::fuzz_target;
use uniproxy_fcgi::{Gateway, Header, HttpVersion, Request, Status, parse_app_head, write_gateway};

/// The variables of a uwsgi block, or how it is broken.
fn read(mut block: &[u8]) -> Vec<(&[u8], &[u8])> {
    let mut vars = Vec::new();
    while !block.is_empty() {
        let mut take = || {
            let len = usize::from(u16::from_le_bytes([block[0], block[1]]));
            let (part, rest) = block[2..].split_at(len);
            block = rest;
            part
        };
        vars.push((take(), take()));
    }
    vars
}

fuzz_target!(|data: &[u8]| {
    // What an application answers.
    let mut slots = [Header::default(); 16];
    if let Ok(Status::Complete { head_len, value }) = parse_app_head(data, 4096, &mut slots) {
        assert!(head_len <= data.len() && value.status >= 200);
        assert!(value.headers.iter().all(|h| !h.name.is_empty()));
    }
    // What it is told.
    let parts: Vec<&[u8]> = data.split(|&b| b == 0).collect();
    let field = |i: usize| parts.get(i).copied().unwrap_or(b"");
    let headers = [Header { name: field(2), value: field(3) }, Header { name: b"X_Foo", value: field(1) }];
    let extra = [(field(5), field(6))];
    let req = Request {
        method: field(0),
        target: field(1),
        version: HttpVersion::Http11,
        headers: &headers,
        client: "192.0.2.9:1".parse().ok(),
        server: "192.0.2.1:443".parse().ok(),
        tls: true,
        content_length: 7,
        remote_user: None,
        path: field(4),
        split: None,
        extra: &extra,
    };
    let (mut uwsgi, mut scgi) = (Vec::new(), Vec::new());
    let a = write_gateway(&mut uwsgi, Gateway::Uwsgi { modifier1: 0, modifier2: 0 }, &req);
    let b = write_gateway(&mut scgi, Gateway::Scgi, &req);
    assert!(a.is_ok() == !uwsgi.is_empty() && b.is_ok() == !scgi.is_empty(), "a refused request leaves nothing behind");
    if a.is_ok() {
        let mut names: Vec<&[u8]> = read(&uwsgi[4..]).into_iter().map(|(name, _)| name).collect();
        let all = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), all, "a variable is there twice");
    }
});
