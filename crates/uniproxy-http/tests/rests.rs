//! Clients that rest between their requests: they cost no buffers, and nothing of what they send after
//! that is lost.

use crate::support;

use std::io::Write;
use std::time::Duration;

use rustls::pki_types::ServerName;
use support::*;
use uniproxy_buf::Buf;
use uniproxy_http::HttpOptions;
use uniproxy_rt::{self as rt, TcpStream};
use uniproxy_tls::{RootsChoice, TlsClientStream, client_config};

const REST: Duration = Duration::from_millis(1300);

#[test]
fn a_client_that_rests_has_no_buffer() {
    rt::block_on(async {
        let b = backend(|_| ok("fine"));
        let p = proxy(&format!("sites:\n{}", site("a.test", b.addr)), HttpOptions::default());
        let ask = move || {
            let mut all: Vec<_> = (0..50).map(|_| (connect(p), Vec::new())).collect();
            for (s, pending) in &mut all[..25] {
                s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
                assert_eq!(read_resp(s, pending, false).unwrap().status, 200);
            }
            all
        };
        let rest = client(ask).await;
        let held = || rt::small_buf_pool().handed_out();
        assert!(held() >= 50, "at first each of them has one: {}", held());
        rt::sleep(REST).await;
        assert!(held() < 5, "{} buffers for {} clients that rest", held(), rest.len());
    });
}

/// The request comes in pieces, the first of them after a while; and then another after a while.
fn talk(mut s: impl std::io::Read + Write) -> Vec<String> {
    let mut answers = Vec::new();
    for body in ["one", "two"] {
        std::thread::sleep(REST);
        for piece in ["PO", "ST / HTTP/1.1\r\nHost: a.test\r\nConte", "nt-Length: 3\r\n\r\n", body] {
            s.write_all(piece.as_bytes()).unwrap();
            s.flush().unwrap();
            std::thread::sleep(Duration::from_millis(20));
        }
        let (mut got, mut buf) = (Vec::new(), [0; 4096]);
        while !got.ends_with(body.as_bytes()) {
            match s.read(&mut buf).unwrap() {
                0 => break,
                n => got.extend_from_slice(&buf[..n]),
            }
        }
        answers.push(String::from_utf8(got).unwrap().rsplit("\r\n\r\n").next().unwrap().to_owned());
    }
    answers
}

#[test]
fn what_comes_after_a_rest_is_whole() {
    rt::block_on(async {
        let b = backend(|r| ok(std::str::from_utf8(&r.body).unwrap()));
        let p = proxy(&format!("sites:\n{}", site("a.test", b.addr)), HttpOptions::default());
        assert_eq!(client(move || talk(connect(p))).await, ["one", "two"]);
    });
}

#[test]
fn what_comes_after_a_rest_over_tls_is_whole() {
    rt::block_on(async {
        let b = backend(|r| ok(std::str::from_utf8(&r.body).unwrap()));
        let p = crate::https::https_proxy(&format!("sites:\n{}", site("a.test", b.addr)), &["a.test"]);
        let config = client_config(RootsChoice::DangerousInsecureSkipVerifyForTestBackends, &[b"http/1.1"]).unwrap();
        let tcp = TcpStream::connect(p).await.unwrap();
        let s = TlsClientStream::connect(tcp, ServerName::try_from("a.test").unwrap(), config).await.unwrap();
        for body in ["one", "two"] {
            rt::sleep(REST).await;
            assert!(rt::small_buf_pool().handed_out() < 5, "{}", rt::small_buf_pool().handed_out());
            for piece in ["PO", "ST / HTTP/1.1\r\nHost: a.test\r\nConte", "nt-Length: 3\r\n\r\n", body] {
                s.send_all(Buf::from_vec(piece.into())).await.0.unwrap();
                rt::sleep(Duration::from_millis(20)).await;
            }
            let mut got = Vec::new();
            while !got.ends_with(body.as_bytes()) {
                let (n, buf) = s.recv(rt::buf_pool().get()).await;
                assert!(n.unwrap() > 0);
                got.extend_from_slice(buf.as_slice());
            }
            assert!(got.starts_with(b"HTTP/1.1 200 OK\r\n"));
        }
    });
}
