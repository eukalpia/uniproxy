//! `backend_tls.verify_host` through the proxy: the backend's certificate must carry that name,
//! while the SNI the proxy sends stays the configured `sni`.

use crate::support;

use std::net::SocketAddr;
use std::sync::Arc;

use support::*;
use uniproxy_buf::Buf;
use uniproxy_http::HttpOptions;
use uniproxy_rt::{self as rt, TcpListener};
use uniproxy_tls::{CertStore, TlsStream, server_config};

/// Removes the directory with the CA file when the test ends, also on a panic.
struct TempDir(std::path::PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A TLS backend whose certificate is for `name`. It answers with the SNI it was sent.
fn tls_backend(name: &str) -> (SocketAddr, String) {
    let ck = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
    let pem = ck.cert.pem();
    // The default certificate: the backend answers whatever SNI the proxy sends.
    let store = CertStore::from_pem(pem.as_bytes(), ck.signing_key.serialize_pem().as_bytes()).unwrap();
    let tls = server_config(Arc::new(store), &[b"http/1.1"]).unwrap();
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    rt::spawn(async move {
        loop {
            let Ok((tcp, _)) = l.accept().await else { return };
            let tls = tls.clone();
            rt::spawn(async move {
                let Ok(s) = TlsStream::accept(tcp, tls, std::time::Duration::from_secs(5)).await else { return };
                let sni = s.sni().unwrap_or("-").to_string();
                let mut buf = rt::buf_pool().get();
                let mut seen = Vec::new();
                loop {
                    let (r, b) = s.recv(buf).await;
                    buf = b;
                    match r {
                        Ok(n) if n > 0 => {
                            seen.extend_from_slice(buf.as_slice());
                            buf.clear();
                        }
                        _ => return,
                    }
                    while let Some(i) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                        seen.drain(..i + 4);
                        let body = format!("tls:{sni}");
                        let resp = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}", body.len());
                        if s.send_all(Buf::from_vec(resp.into_bytes())).await.0.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    (addr, pem)
}

fn write_ca(tag: &str, pem: &str) -> (TempDir, String) {
    let dir = TempDir(std::env::temp_dir().join(format!("uniproxy-verify-host-{}-{tag}", std::process::id())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let p = dir.0.join("ca.pem");
    std::fs::write(&p, pem).unwrap();
    let path = p.to_string_lossy().into_owned();
    (dir, path)
}

fn get(p: SocketAddr) -> Resp {
    one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()
}

#[test]
fn verify_host_is_checked_against_the_certificate_and_the_sni_stays() {
    rt::block_on(async {
        let (b, pem) = tls_backend("right.internal");
        let (_dir, ca) = write_ca("right", &pem);
        let right = proxy(
            &format!(
                "sites:\n  a.test:\n    to: \"https://{b}\"\n    backend_tls: {{ ca: \"{ca}\", sni: front.internal, verify_host: right.internal }}\n    health: off\n"
            ),
            HttpOptions::default(),
        );
        let wrong = proxy(
            &format!(
                "sites:\n  a.test:\n    to: \"https://{b}\"\n    backend_tls: {{ ca: \"{ca}\", sni: front.internal, verify_host: wrong.internal }}\n    health: off\n"
            ),
            HttpOptions::default(),
        );
        let (ok, refused) = client(move || (get(right), get(wrong))).await;
        assert_eq!(ok.status, 200, "{}", String::from_utf8_lossy(&ok.body));
        // The backend answers with the SNI it received: the configured one, not verify_host.
        assert_eq!(ok.body, b"tls:front.internal");
        assert_ne!(refused.status, 200, "a certificate for another name was accepted");
    });
}
