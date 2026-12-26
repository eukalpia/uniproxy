//! Shared helpers for the integration tests.
//!
//! Every certificate and key is generated at test time with `rcgen`; no key material is
//! committed to the repository.

#![allow(dead_code)]

use std::future::{Future, poll_fn};
use std::io;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use uniproxy_buf::Buf;
use uniproxy_rt::{self as rt, TcpStream};
use uniproxy_tls::{CertStore, TlsClientStream, TlsStream};
use uniproxy_tls::{RootsChoice, ServerConfig, client_config, server_config};

/// Lets the helpers below work with either the server or the client stream.
pub trait Pipe {
    fn recv_buf(&self, buf: Buf) -> impl Future<Output = (io::Result<usize>, Buf)>;
    fn send_buf(&self, buf: Buf) -> impl Future<Output = (io::Result<()>, Buf)>;
}

impl Pipe for TlsStream {
    fn recv_buf(&self, buf: Buf) -> impl Future<Output = (io::Result<usize>, Buf)> {
        self.recv(buf)
    }
    fn send_buf(&self, buf: Buf) -> impl Future<Output = (io::Result<()>, Buf)> {
        self.send_all(buf)
    }
}

impl Pipe for TlsClientStream {
    fn recv_buf(&self, buf: Buf) -> impl Future<Output = (io::Result<usize>, Buf)> {
        self.recv(buf)
    }
    fn send_buf(&self, buf: Buf) -> impl Future<Output = (io::Result<()>, Buf)> {
        self.send_all(buf)
    }
}

/// A throwaway certificate authority.
pub struct Ca {
    pub pem: String,
    issuer: CertifiedIssuer<'static, KeyPair>,
}

/// Creates a CA that signs test leaves.
pub fn ca() -> Ca {
    ca_of(CertificateParams::new(vec!["uniproxy test CA".to_string()]).expect("params"))
}

/// The same with a name of its own: the others have all the same one.
pub fn ca_named(name: &str) -> Ca {
    let mut params = CertificateParams::new(vec![name.to_string()]).expect("params");
    params.distinguished_name.push(rcgen::DnType::CommonName, name);
    ca_of(params)
}

pub fn ca_of(mut params: CertificateParams) -> Ca {
    let key = KeyPair::generate().expect("keygen");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = CertifiedIssuer::self_signed(params, key).expect("self-sign CA");
    Ca {
        pem: issuer.pem(),
        issuer,
    }
}

/// A CA of this name below another one, with whatever `change` does to it.
pub fn ca_below(ca: &Ca, name: &str, change: impl FnOnce(&mut CertificateParams)) -> Ca {
    let mut params = CertificateParams::new(Vec::new()).expect("params");
    params.distinguished_name.push(rcgen::DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    change(&mut params);
    let issuer = CertifiedIssuer::signed_by(params, KeyPair::generate().expect("keygen"), &ca.issuer).expect("sign CA");
    Ca { pem: issuer.pem(), issuer }
}

/// A leaf for `name` with whatever `change` does to it. `None`: it signs itself.
pub fn leaf_like(ca: Option<&Ca>, name: &str, change: impl FnOnce(&mut CertificateParams)) -> Leaf {
    let key = KeyPair::generate().expect("keygen");
    let mut params = CertificateParams::new(vec![name.to_string()]).expect("params");
    change(&mut params);
    let cert = match ca {
        Some(ca) => params.signed_by(&key, &ca.issuer),
        None => params.self_signed(&key),
    }
    .expect("sign leaf");
    Leaf { cert_pem: cert.pem(), key_pem: key.serialize_pem(), cert_der: cert.der().to_vec() }
}

/// A leaf certificate and its key, both PEM.
pub struct Leaf {
    pub cert_pem: String,
    pub key_pem: String,
    pub cert_der: Vec<u8>,
}

/// Issues a leaf for `names` (DNS SANs, wildcards allowed) signed by `ca`.
pub fn leaf(ca: &Ca, names: &[&str]) -> Leaf {
    let key = KeyPair::generate().expect("keygen");
    let params = CertificateParams::new(names.iter().map(|n| n.to_string()).collect::<Vec<_>>())
        .expect("params");
    let cert = params.signed_by(&key, &ca.issuer).expect("sign leaf");
    Leaf {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        cert_der: cert.der().to_vec(),
    }
}

/// Like [`leaf`], with a key of `alg` (ECDSA P-384, Ed25519, …) instead of ECDSA P-256.
pub fn leaf_with(ca: &Ca, names: &[&str], alg: &'static rcgen::SignatureAlgorithm) -> Leaf {
    let key = KeyPair::generate_for(alg).expect("keygen");
    let params = CertificateParams::new(names.iter().map(|n| n.to_string()).collect::<Vec<_>>())
        .expect("params");
    let cert = params.signed_by(&key, &ca.issuer).expect("sign leaf");
    Leaf {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        cert_der: cert.der().to_vec(),
    }
}

/// Server config for `store` offering `alpn`.
pub fn server_cfg(store: CertStore, alpn: &[&[u8]]) -> Arc<ServerConfig> {
    server_config(Arc::new(store), alpn).expect("server config")
}

/// Client config trusting `ca_pem` and offering `alpn`.
pub fn client_cfg(ca_pem: &str, alpn: &[&[u8]]) -> Arc<uniproxy_tls::ClientConfig> {
    client_config(RootsChoice::CustomCaPem(ca_pem.as_bytes().to_vec()), alpn)
        .expect("client config")
}

/// Runs `fut` on the current thread's runtime with a watchdog, so a deadlock fails the test
/// instead of hanging it.
pub fn run<F: Future>(fut: F) -> F::Output {
    rt::block_on(async {
        rt::timeout(Duration::from_secs(60), fut)
            .await
            .expect("test deadlocked (60s watchdog)")
    })
}

/// Polls `a` and `b` on the current task until both complete.
pub async fn both<A: Future, B: Future>(a: A, b: B) -> (A::Output, B::Output) {
    let mut a = pin!(a);
    let mut b = pin!(b);
    let (mut ra, mut rb) = (None, None);
    poll_fn(|cx| {
        if ra.is_none()
            && let Poll::Ready(v) = a.as_mut().poll(cx)
        {
            ra = Some(v);
        }
        if rb.is_none()
            && let Poll::Ready(v) = b.as_mut().poll(cx)
        {
            rb = Some(v);
        }
        if ra.is_some() && rb.is_some() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    (ra.expect("a done"), rb.expect("b done"))
}

/// Deterministic test pattern: byte `i` of the stream is `pattern(i)`.
pub fn pattern(start: usize, len: usize) -> Vec<u8> {
    (start..start + len)
        .map(|i| (i.wrapping_mul(31) % 251) as u8)
        .collect()
}

/// Sends all of `data` through `tls` in pool-buffer-sized pieces.
pub async fn send_bytes(tls: &impl Pipe, data: &[u8]) -> io::Result<()> {
    let pool = rt::buf_pool();
    for chunk in data.chunks(pool.buf_size()) {
        let mut b = pool.get();
        b.spare_mut()[..chunk.len()].copy_from_slice(chunk);
        b.commit(chunk.len());
        let (r, _) = tls.send_buf(b).await;
        r?;
    }
    Ok(())
}

/// Receives exactly `want` bytes. Fails with `UnexpectedEof` if the stream ends earlier.
pub async fn recv_exact(tls: &impl Pipe, want: usize) -> io::Result<Vec<u8>> {
    let pool = rt::buf_pool();
    let mut out = Vec::with_capacity(want);
    while out.len() < want {
        let (r, b) = tls.recv_buf(pool.get()).await;
        match r? {
            0 => return Err(io::ErrorKind::UnexpectedEof.into()),
            _ => out.extend_from_slice(b.as_slice()),
        }
    }
    Ok(out)
}

/// Receives until the peer's clean end (`Ok(0)`), returning everything received.
pub async fn recv_to_end(tls: &impl Pipe) -> io::Result<Vec<u8>> {
    let pool = rt::buf_pool();
    let mut out = Vec::new();
    loop {
        let (r, b) = tls.recv_buf(pool.get()).await;
        match r? {
            0 => return Ok(out),
            _ => out.extend_from_slice(b.as_slice()),
        }
    }
}

/// Connects a raw TCP socket to `addr`.
pub async fn tcp(addr: std::net::SocketAddr) -> TcpStream {
    TcpStream::connect(addr).await.expect("tcp connect")
}

/// A leaf with a fixed serial number, so that a test can revoke it.
pub fn leaf_serial(ca: &Ca, names: &[&str], serial: u8) -> Leaf {
    let key = KeyPair::generate().expect("keygen");
    let mut params = CertificateParams::new(names.iter().map(|n| n.to_string()).collect::<Vec<_>>())
        .expect("params");
    params.serial_number = Some(rcgen::SerialNumber::from(vec![serial]));
    let cert = params.signed_by(&key, &ca.issuer).expect("sign leaf");
    Leaf {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        cert_der: cert.der().to_vec(),
    }
}

/// A leaf whose validity window is `[not_before, not_after]`.
pub fn leaf_validity(ca: &Ca, names: &[&str], not_before: time::OffsetDateTime, not_after: time::OffsetDateTime) -> Leaf {
    let key = KeyPair::generate().expect("keygen");
    let mut params = CertificateParams::new(names.iter().map(|n| n.to_string()).collect::<Vec<_>>())
        .expect("params");
    params.not_before = not_before;
    params.not_after = not_after;
    let cert = params.signed_by(&key, &ca.issuer).expect("sign leaf");
    Leaf {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        cert_der: cert.der().to_vec(),
    }
}

/// A CRL signed by `ca` that revokes the leaves with these serial numbers (one byte each).
/// `next_update` in the past makes it expired.
pub fn crl(ca: &Ca, revoked: &[u8], next_update: time::OffsetDateTime) -> String {
    use rcgen::{CertificateRevocationListParams, KeyIdMethod, RevokedCertParams, SerialNumber};
    let now = time::OffsetDateTime::now_utc();
    let params = CertificateRevocationListParams {
        this_update: now - time::Duration::days(2),
        next_update,
        crl_number: SerialNumber::from(vec![1]),
        issuing_distribution_point: None,
        revoked_certs: revoked
            .iter()
            .map(|s| RevokedCertParams {
                serial_number: SerialNumber::from(vec![*s]),
                revocation_time: now - time::Duration::days(1),
                reason_code: None,
                invalidity_date: None,
            })
            .collect(),
        key_identifier_method: KeyIdMethod::Sha256,
    };
    params.signed_by(&ca.issuer).expect("sign CRL").pem().expect("CRL PEM")
}
