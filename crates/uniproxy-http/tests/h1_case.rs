//! `h1_case_client` and `h1_case_server`: the names of headers as a peer wants to read them.

use std::io::{Read, Write};
use std::net::TcpListener;

use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

use crate::support::*;

/// What goes over the wire: the request that the server gets, and the answer that the client gets.
fn over_the_wire(options: &str) -> (String, String) {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = server.local_addr().unwrap();
    let got = std::thread::spawn(move || {
        let (mut c, _) = server.accept().unwrap();
        let (mut head, mut byte) = (Vec::new(), [0u8]);
        while !head.ends_with(b"\r\n\r\n") {
            c.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
        }
        c.write_all(b"HTTP/1.1 200 OK\r\nx-api-token: a: b\r\ncontent-length: 2\r\n\r\nok").unwrap();
        String::from_utf8(head).unwrap()
    });
    let yaml = format!("sites:\n  a.test:\n    to: [\"{address}\"]\n    health: off\n{options}");
    let answer = rt::block_on(async move {
        let p = proxy(&yaml, HttpOptions::default());
        client(move || {
            let mut c = connect(p);
            c.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\nx-api-token: k\r\nConnection: close\r\n\r\n").unwrap();
            let mut all = Vec::new();
            c.read_to_end(&mut all).unwrap();
            String::from_utf8(all).unwrap()
        })
        .await
    });
    (got.join().unwrap(), answer)
}

#[test]
fn names_are_written_as_the_list_has_them_to_the_side_that_asks() {
    let (request, answer) = over_the_wire("    options:\n      h1_case_server: [X-API-Token, Host]\n");
    assert!(request.contains("\r\nX-API-Token: k\r\n") && request.contains("\r\nHost: a.test\r\n"), "{request}");
    assert!(answer.contains("\r\nx-api-token: a: b\r\n"), "the client did not ask: {answer}");
    let (request, answer) = over_the_wire("    options:\n      h1_case_client: [X-API-Token, Content-Length]\n");
    assert!(answer.contains("\r\nX-API-Token: a: b\r\n") && answer.contains("\r\nContent-Length: 2\r\n"), "{answer}");
    assert!(answer.ends_with("\r\n\r\nok"), "{answer}");
    assert!(request.contains("\r\nx-api-token: k\r\n"), "{request}");
}
