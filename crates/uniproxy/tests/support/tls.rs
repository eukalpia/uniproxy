//! Certificates, and clients that look at the one they are shown.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use uniproxy_tls::{RootsChoice, client_config};

use super::connect;

/// A certificate, its key (both PEM) and its DER.
pub struct Pems {
    pub cert: String,
    pub key: String,
    pub der: Vec<u8>,
}

impl Pems {
    /// The certificate and the key in one text.
    pub fn both(&self) -> String {
        format!("{}{}", self.cert, self.key)
    }
}

/// A self-signed certificate.
pub fn leaf(names: &[&str]) -> Pems {
    let ck = rcgen::generate_simple_self_signed(names.iter().map(|n| n.to_string()).collect::<Vec<_>>()).unwrap();
    Pems { cert: ck.cert.pem(), key: ck.signing_key.serialize_pem(), der: ck.cert.der().to_vec() }
}

/// A TLS connection of a client.
pub type Tls = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

/// A client that trusts everyone, asks for `name` (an address: for no name), speaks `alpn` and
/// shows `own`. `None`: the proxy refuses it. In TLS 1.3 a client learns that its certificate is
/// refused only when it reads.
pub fn handshake(port: u16, name: &str, alpn: &[&[u8]], own: Option<&Pems>) -> Option<Tls> {
    let mut config = client_config(RootsChoice::DangerousInsecureSkipVerifyForTestBackends, alpn).unwrap();
    if let Some(own) = own {
        let chain = vec![CertificateDer::from_pem_slice(own.cert.as_bytes()).unwrap()];
        let key = PrivateKeyDer::from_pem_slice(own.key.as_bytes()).unwrap();
        let signer = rustls::crypto::ring::sign::any_supported_type(&key).unwrap();
        let shown = rustls::sign::CertifiedKey::new(chain, signer);
        Arc::make_mut(&mut config).client_auth_cert_resolver = Arc::new(rustls::sign::SingleCertAndKey::from(shown));
    }
    let mut sock = connect(port);
    let mut conn = rustls::ClientConnection::new(config, ServerName::try_from(name.to_string()).unwrap()).unwrap();
    conn.complete_io(&mut sock).ok()?;
    Some(rustls::StreamOwned::new(conn, sock))
}

/// The certificate that the proxy shows to who asks for `name`, or `None` if it refuses.
pub fn seen(port: u16, name: &str) -> Option<Vec<u8>> {
    let tls = handshake(port, name, &[], None)?;
    tls.conn.peer_certificates()?.first().map(|c| c.to_vec())
}

/// Sends `text` and returns what comes back until the connection ends.
pub fn talk(mut tls: Tls, text: &str) -> String {
    let _ = tls.write_all(text.as_bytes());
    tls.conn.send_close_notify();
    let _ = tls.flush();
    let mut said = Vec::new();
    let _ = tls.read_to_end(&mut said);
    String::from_utf8_lossy(&said).into_owned()
}
