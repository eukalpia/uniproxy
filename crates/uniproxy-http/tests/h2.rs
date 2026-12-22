//! HTTP/2 (h2c prior knowledge) to the proxy, HTTP/1.1 to the backend.

mod support;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream as StdStream};
use std::time::Duration;

use support::*;
use uniproxy_h2::frame::{self, Frame, decode_frame, encode_data, encode_headers, encode_settings, encode_settings_ack};
use uniproxy_h2::hpack::{DecodeLimits, Decoder, Encoder, Indexing};
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

#[derive(Debug, Default, Clone)]
struct H2Resp {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    reset: bool,
}

impl H2Resp {
    fn header(&self, n: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str())
    }
}

/// A tiny blocking HTTP/2 client: one connection, several requests (one per stream).
struct Client {
    s: StdStream,
    enc: Encoder,
    dec: Decoder,
    pending: Vec<u8>,
    next: u32,
}

impl Client {
    fn connect(addr: SocketAddr) -> Client {
        let mut s = StdStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        encode_settings(&mut out, &[]).unwrap();
        s.write_all(&out).unwrap();
        Client { s, enc: Encoder::new(4096), dec: Decoder::new(4096), pending: Vec::new(), next: 1 }
    }

    fn send(&mut self, method: &str, authority: &str, path: &str, extra: &[(&str, &str)], body: Option<&[u8]>) -> u32 {
        let sid = self.next;
        self.next += 2;
        let mut fields: Vec<(&[u8], &[u8], Indexing)> = vec![
            (b":method", method.as_bytes(), Indexing::Incremental),
            (b":scheme", b"http", Indexing::Incremental),
            (b":authority", authority.as_bytes(), Indexing::Incremental),
            (b":path", path.as_bytes(), Indexing::Incremental),
        ];
        for (n, v) in extra {
            fields.push((n.as_bytes(), v.as_bytes(), Indexing::Incremental));
        }
        let mut block = Vec::new();
        self.enc.encode(fields, &mut block);
        let mut out = Vec::new();
        encode_headers(&mut out, sid, body.is_none(), true, None, &block).unwrap();
        if let Some(b) = body {
            for chunk in b.chunks(16_000) {
                encode_data(&mut out, sid, false, chunk).unwrap();
            }
            encode_data(&mut out, sid, true, &[]).unwrap();
        }
        self.s.write_all(&out).unwrap();
        sid
    }

    /// Reads frames until stream `sid` ends; answers SETTINGS/PING and grants window.
    fn read(&mut self, sid: u32) -> H2Resp {
        let mut r = H2Resp::default();
        loop {
            while let Some((_, used)) = decode_frame(&self.pending, 1 << 24).unwrap() {
                // Re-decode from an owned copy so `pending` can be drained.
                let owned = self.pending[..used].to_vec();
                self.pending.drain(..used);
                let (f, _) = decode_frame(&owned, 1 << 24).unwrap().unwrap();
                match f {
                    Frame::Settings { ack: false, .. } => {
                        let mut out = Vec::new();
                        encode_settings_ack(&mut out).unwrap();
                        self.s.write_all(&out).unwrap();
                    }
                    Frame::Headers { stream_id, end_stream, block, .. } if stream_id == sid => {
                        let mut hs = Vec::new();
                        self.dec
                            .decode(block, &DecodeLimits::default(), &mut |n: &[u8], v: &[u8], _| {
                                hs.push((String::from_utf8_lossy(n).into_owned(), String::from_utf8_lossy(v).into_owned()))
                            })
                            .unwrap();
                        if r.status == 0 {
                            r.status = hs.iter().find(|(n, _)| n == ":status").unwrap().1.parse().unwrap();
                            r.headers = hs;
                        }
                        if end_stream {
                            return r;
                        }
                    }
                    Frame::Data { stream_id, end_stream, data, flow_len } if stream_id == sid => {
                        r.body.extend_from_slice(data);
                        if flow_len > 0 {
                            let mut out = Vec::new();
                            frame::encode_window_update(&mut out, 0, flow_len).unwrap();
                            frame::encode_window_update(&mut out, sid, flow_len).unwrap();
                            self.s.write_all(&out).unwrap();
                        }
                        if end_stream {
                            return r;
                        }
                    }
                    Frame::RstStream { stream_id, .. } if stream_id == sid => {
                        r.reset = true;
                        return r;
                    }
                    _ => {}
                }
            }
            let mut b = [0u8; 65536];
            let n = self.s.read(&mut b).expect("read");
            assert!(n > 0, "connection closed while waiting for stream {sid}");
            self.pending.extend_from_slice(&b[..n]);
        }
    }
}

#[test]
fn h2c_get_is_proxied_to_http1_backend() {
    rt::block_on(async {
        let b = backend(|_| ok("hello h2"));
        let p = proxy(&format!("sites:\n{}", site("a.test", b.addr)), HttpOptions::default());
        let (r1, r2) = client(move || {
            let mut c = Client::connect(p);
            let s1 = c.send("GET", "a.test", "/one?x=1", &[("cookie", "a=1"), ("cookie", "b=2")], None);
            let r1 = c.read(s1);
            let s2 = c.send("GET", "a.test", "/two", &[], None);
            (r1, c.read(s2))
        })
        .await;
        assert_eq!(r1.status, 200);
        assert_eq!(r1.body, b"hello h2");
        assert_eq!(r2.body, b"hello h2");
        let seen = b.seen.borrow();
        assert!(seen[0].head.starts_with("GET /one?x=1 HTTP/1.1\r\n"), "{}", seen[0].head);
        assert_eq!(seen[0].header("host").as_deref(), Some("a.test"));
        assert_eq!(seen[0].header("cookie").as_deref(), Some("a=1; b=2"), "cookies are joined for HTTP/1");
        assert_eq!(b.connections.get(), 1, "both streams reuse one backend connection");
    });
}

#[test]
fn h2c_post_body_and_unknown_host() {
    rt::block_on(async {
        let b = backend(|s| ok(&s.body.len().to_string()));
        let p = proxy(&format!("sites:\n{}", site("a.test", b.addr)), HttpOptions::default());
        let (post, chunked, missing) = client(move || {
            let mut c = Client::connect(p);
            let big = vec![b'z'; 200_000];
            let s1 = c.send("POST", "a.test", "/up", &[("content-length", "200000")], Some(&big));
            let r1 = c.read(s1);
            let s2 = c.send("POST", "a.test", "/up2", &[], Some(b"no length here"));
            let r2 = c.read(s2);
            let s3 = c.send("GET", "nope.test", "/", &[], None);
            (r1, r2, c.read(s3))
        })
        .await;
        assert_eq!(post.body, b"200000");
        assert_eq!(chunked.body, b"14", "body without content-length is chunked to the backend");
        assert_eq!(missing.status, 404);
        assert_eq!(b.seen.borrow()[1].header("transfer-encoding").as_deref(), Some("chunked"));
    });
}

#[test]
fn h2c_large_chunked_response_respects_flow_control() {
    rt::block_on(async {
        let body: String = "abcdefghij".repeat(30_000); // 300 KB, beyond the 64 KiB initial window
        let resp = {
            let mut r = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n".to_vec();
            for c in body.as_bytes().chunks(7_000) {
                r.extend_from_slice(format!("{:x}\r\n", c.len()).as_bytes());
                r.extend_from_slice(c);
                r.extend_from_slice(b"\r\n");
            }
            r.extend_from_slice(b"0\r\n\r\n");
            r
        };
        let b = backend(move |_| resp.clone());
        let p = proxy(&format!("sites:\n{}", site("a.test", b.addr)), HttpOptions::default());
        let r = client(move || {
            let mut c = Client::connect(p);
            let s = c.send("GET", "a.test", "/big", &[], None);
            c.read(s)
        })
        .await;
        assert_eq!(r.status, 200);
        assert_eq!(r.body.len(), body.len());
        assert!(r.header("transfer-encoding").is_none() && r.header("connection").is_none(), "{:?}", r.headers);
    });
}

#[test]
fn h2c_request_and_response_rules_apply() {
    rt::block_on(async {
        let b = backend(|_| b"HTTP/1.1 200 OK\r\nServer: Apache\r\ncontent-length: 2\r\n\r\nok".to_vec());
        let cfg = format!(
            "sites:\n  a.test:\n    to: [\"{}\"]\n    http_request:\n      - \"deny status 403 if {{ path_beg /admin }}\"\n      - \"set-header X-Via-H2 yes\"\n    http_response:\n      - \"del-header Server\"\n      - \"set-header X-Frame-Options DENY\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let (denied, ok) = client(move || {
            let mut c = Client::connect(p);
            let s1 = c.send("GET", "a.test", "/admin", &[], None);
            let r1 = c.read(s1);
            let s2 = c.send("GET", "a.test", "/x", &[], None);
            (r1, c.read(s2))
        })
        .await;
        assert_eq!(denied.status, 403);
        assert_eq!(ok.status, 200);
        assert_eq!(ok.body, b"ok");
        assert!(ok.headers.iter().all(|(n, _)| n != "server"), "{:?}", ok.headers);
        assert!(ok.headers.iter().any(|(n, v)| n == "x-frame-options" && v == "DENY"), "{:?}", ok.headers);
        let seen = b.seen.borrow();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].header("x-via-h2").as_deref(), Some("yes"));
    });
}

#[test]
fn h2c_requests_report_http_version_2() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let cfg = format!(
            "sites:\n  a.test:\n    to: [\"{}\"]\n    http_request:\n      - \"set-header X-Ver %[req.ver]\"\n      - \"deny status 403 if HTTP_1.1\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let r = client(move || {
            let mut c = Client::connect(p);
            let s = c.send("GET", "a.test", "/", &[], None);
            c.read(s)
        })
        .await;
        assert_eq!(r.status, 200, "an HTTP/2 request is not HTTP_1.1");
        assert_eq!(b.seen.borrow()[0].header("x-ver").as_deref(), Some("2.0"));
    });
}

#[test]
fn h2c_responses_are_compressed_when_the_site_compresses() {
    rt::block_on(async {
        let page: Vec<u8> = (0..300).flat_map(|i| format!("{{\"n\":{i},\"text\":\"repeated json\"}}\n").into_bytes()).collect();
        let pg = page.clone();
        let b = backend(move |_| {
            let mut r = format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n", pg.len()).into_bytes();
            r.extend_from_slice(&pg);
            r
        });
        let p = proxy(&format!("sites:\n  a.test:\n    to: [\"{}\"]\n    compress: on\n", b.addr), HttpOptions::default());
        let r = client(move || {
            let mut c = Client::connect(p);
            let s = c.send("GET", "a.test", "/", &[("accept-encoding", "gzip")], None);
            c.read(s)
        })
        .await;
        assert_eq!(r.status, 200);
        assert!(r.headers.iter().any(|(n, v)| n == "content-encoding" && v == "gzip"), "{:?}", r.headers);
        assert!(r.headers.iter().all(|(n, _)| n != "content-length"), "{:?}", r.headers);
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(&r.body[..]), &mut out).unwrap();
        assert_eq!(out, page);
    });
}

#[test]
fn h2c_misses_are_stored_and_served_from_the_cache() {
    rt::block_on(async {
        let b = backend(|_| b"HTTP/1.1 200 OK\r\ncache-control: max-age=60\r\ncontent-length: 5\r\n\r\nhello".to_vec());
        let p = proxy(&format!("sites:\n  a.test:\n    to: [\"{}\"]\n    cache: {{ size: 1m }}\n", b.addr), HttpOptions::default());
        let (r1, r2) = client(move || {
            let mut c = Client::connect(p);
            let s1 = c.send("GET", "a.test", "/x", &[], None);
            let r1 = c.read(s1);
            let s2 = c.send("GET", "a.test", "/x", &[], None);
            (r1, c.read(s2))
        })
        .await;
        assert_eq!(r1.body, b"hello");
        assert_eq!(r2.body, b"hello");
        assert!(r2.headers.iter().any(|(n, _)| n == "age"), "{:?}", r2.headers);
        assert_eq!(b.seen.borrow().len(), 1);
    });
}

#[test]
fn h2c_auth_with_a_hashed_password_and_a_request_body() {
    rt::block_on(async {
        const HASH: &str = "$6$bbe605c2cce4c642$BiBOywFAm9kdv6ZPpj2GaKVqeh/.c21pf1uFBaq.e59KEE2Ej74iJleXaLXURYV6uh5LF4K7dDc4vtRtPiiKB/";
        let b = backend(|s| ok(&s.body.len().to_string()));
        let cfg = format!(
            "userlists:\n  staff:\n    alice: \"{HASH}\"\nsites:\n  a.test:\n    to: [\"{}\"]\n    http_request:\n      - \"auth if !{{ http_auth(staff) }}\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let (denied, ok) = client(move || {
            let mut c = Client::connect(p);
            let s1 = c.send("GET", "a.test", "/", &[], None);
            let r1 = c.read(s1);
            let body = vec![b'x'; 50_000];
            let s2 = c.send("POST", "a.test", "/up", &[("authorization", "Basic YWxpY2U6Zm9vYmFy"), ("content-length", "50000")], Some(&body));
            (r1, c.read(s2))
        })
        .await;
        assert_eq!(denied.status, 401);
        assert_eq!(ok.status, 200);
        assert_eq!(ok.body, b"50000", "the body that arrived during the check was kept");
    });
}

#[test]
fn h2c_front_connection_reports_http_major_2_and_a_stream_limit_is_unknown() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let cfg = format!(
            "sites:\n  a.test:\n    to: [\"{}\"]\n    http_request:\n      - \"set-header X-Fc-Http %[fc_http_major]\"\n      - \"set-header X-Fc-Err %[fc_err]\"\n      - \"set-header X-Fc-Limit %[fc_settings_streams_limit]\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let r = client(move || {
            let mut c = Client::connect(p);
            let s = c.send("GET", "a.test", "/", &[], None);
            c.read(s)
        })
        .await;
        assert_eq!(r.status, 200);
        let seen = b.seen.borrow();
        assert_eq!(seen[0].header("x-fc-http").as_deref(), Some("2"));
        assert_eq!(seen[0].header("x-fc-err").as_deref(), Some("0"));
        // HTTP/2's stream limit is negotiated with the client and not kept: the fetch is absent,
        // so the header is set empty.
        assert_eq!(seen[0].header("x-fc-limit").as_deref(), Some(""));
    });
}

#[test]
fn h2c_generated_errors_use_the_site_pages() {
    rt::block_on(async {
        let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("h2_error_pages");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("deny403.http");
        std::fs::write(&file, b"HTTP/1.1 403 Forbidden\r\nContent-length: 7\r\nContent-Type: text/plain\r\n\r\ndenied\n").unwrap();
        let b = backend(|_| ok("ok"));
        let cfg = format!(
            "http_errors:\n  gen:\n    403: {f}\nsites:\n  a.test:\n    to: [\"{be}\"]\n    errorfiles: gen\n    http_request:\n      - \"deny status 403 if {{ path_beg /admin }}\"\n      - \"deny status 404 if {{ path_beg /gone }}\"\n",
            f = file.display(),
            be = b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let (file_page, builtin_page, ok_page) = client(move || {
            let mut c = Client::connect(p);
            let s1 = c.send("GET", "a.test", "/admin", &[], None);
            let s2 = c.send("GET", "a.test", "/gone", &[], None);
            let s3 = c.send("GET", "a.test", "/x", &[], None);
            (c.read(s1), c.read(s2), c.read(s3))
        })
        .await;
        assert_eq!(file_page.status, 403);
        assert_eq!(file_page.body, b"denied\n");
        assert_eq!(file_page.header("content-type"), Some("text/plain"));
        assert_eq!(builtin_page.status, 404);
        assert_eq!(builtin_page.body, b"<html><body><h1>404 Not Found</h1>\nThe resource could not be found.\n</body></html>\n");
        assert_eq!(ok_page.status, 200);
        assert_eq!(b.seen.borrow().len(), 1, "denied requests reached the backend");
    });
}

#[test]
fn h2c_unique_id_reaches_the_backend_and_restricted_names_are_rejected() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let cfg = format!(
            "sites:\n  a.test:\n    to: [\"{}\"]\n    unique_id:\n      format: \"h2-%[src]\"\n      header: x-uid\n    options:\n      restrict_req_hdr_names: reject\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let (rejected, ok_resp) = client(move || {
            let mut c = Client::connect(p);
            let s1 = c.send("GET", "a.test", "/", &[("x_bad", "1")], None);
            let s2 = c.send("GET", "a.test", "/", &[], None);
            (c.read(s1), c.read(s2))
        })
        .await;
        assert_eq!(rejected.status, 403);
        assert_eq!(ok_resp.status, 200);
        let seen = b.seen.borrow();
        assert_eq!(seen.len(), 1, "the rejected request reached the backend");
        assert_eq!(seen[0].header("x-uid").as_deref(), Some("h2-127.0.0.1"));
    });
}

#[test]
fn h2c_after_response_rules_edit_generated_replies() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let cfg = format!(
            "sites:\n  a.test:\n    to: [\"{}\"]\n    http_request:\n      - \"deny status 403 if {{ path_beg /admin }}\"\n    http_after_response:\n      - \"set-header X-After yes\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let (denied, ok_resp) = client(move || {
            let mut c = Client::connect(p);
            let s1 = c.send("GET", "a.test", "/admin", &[], None);
            let s2 = c.send("GET", "a.test", "/x", &[], None);
            (c.read(s1), c.read(s2))
        })
        .await;
        assert_eq!(denied.status, 403);
        assert_eq!(denied.header("x-after"), Some("yes"));
        assert_eq!(ok_resp.header("x-after"), Some("yes"));
    });
}
