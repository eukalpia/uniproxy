//! Clients that speak HTTP/1.0 know nothing of chunks: they get a body up to the end of the connection.

use std::io::{Read, Write};

use crate::support::{backend, client, connect, proxy, site};
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

/// All that comes in answer to a GET of HTTP/1.0: the head in small letters, and the body.
fn ask(s: &mut std::net::TcpStream, fields: &str) -> (String, Vec<u8>) {
    write!(s, "GET / HTTP/1.0\r\nhost: a.test\r\nconnection: keep-alive\r\n{fields}\r\n").unwrap();
    let mut all = Vec::new();
    s.read_to_end(&mut all).unwrap();
    let end = all.windows(4).position(|w| w == b"\r\n\r\n").expect("a head") + 4;
    (String::from_utf8_lossy(&all[..end]).to_ascii_lowercase(), all[end..].to_vec())
}

#[test]
fn a_client_of_http_1_0_gets_no_chunks() {
    let page = "hello, old world! ".repeat(2000);
    let chunks = |text: &str| {
        let pieces: String = text.as_bytes().chunks(1000).map(|p| format!("{:x}\r\n{}\r\n", p.len(), String::from_utf8_lossy(p))).collect();
        format!("HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ntransfer-encoding: chunked\r\n\r\n{pieces}0\r\nx-end: 1\r\n\r\n").into_bytes()
    };
    let answer = chunks(&page);
    rt::block_on(async {
        let b = backend(move |_| answer.clone());
        for more in ["", "    compress: on\n", "    http_response: [\"set-header x-seen yes\"]\n", "    cache: { size: 1m }\n"] {
            let p = proxy(&format!("sites:\n{}{more}", site("a.test", b.addr)), HttpOptions::default());
            let page = page.clone();
            client(move || {
                for fields in ["", "accept-encoding: gzip\r\n"] {
                    let (head, body) = ask(&mut connect(p), fields);
                    assert!(head.starts_with("http/1.1 200"), "{head}");
                    assert!(!head.contains("transfer-encoding") && !head.contains("chunked"), "{more}{fields}{head}");
                    let body = match head.contains("content-encoding: gzip") {
                        true => {
                            let mut plain = Vec::new();
                            flate2::read::GzDecoder::new(&body[..]).read_to_end(&mut plain).expect("nothing but the coded body");
                            plain
                        }
                        false => body,
                    };
                    assert!(body == page.as_bytes(), "{more}{fields}{head}{} bytes, wanted {}", body.len(), page.len());
                }
            })
            .await;
        }
    });
}
