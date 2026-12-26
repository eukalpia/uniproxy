//! TLS-ALPN-01 (RFC 8737): the certificate that answers a CA's validation handshake.
//!
//! A challenge is open for one name while the ACME client waits for the CA. A handshake whose
//! only ALPN protocol is `acme-tls/1` gets the challenge certificate for its SNI, and no other
//! certificate; a handshake of that kind without an open challenge for its name is refused. No
//! connection that negotiated `acme-tls/1` is ever served. Challenges are process-wide, so every
//! listener thread and the configuration of a reload see the same ones.

use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use rustls::server::ClientHello;
use rustls::sign::CertifiedKey;

use crate::error::Error;

/// The ALPN protocol of the validation handshake.
pub const PROTOCOL: &[u8] = b"acme-tls/1";

/// How many challenges are open. The ordinary handshake only looks at this.
static OPEN: AtomicUsize = AtomicUsize::new(0);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static CHALLENGES: RwLock<Vec<Entry>> = RwLock::new(Vec::new());

struct Entry {
    id: u64,
    /// Lowercase, as SNI is compared.
    name: String,
    cert: Arc<CertifiedKey>,
}

/// An open challenge. Dropping it ends the challenge: its certificate is not offered any more.
#[derive(Debug)]
pub struct Challenge {
    id: u64,
}

/// Opens a challenge for `name`. `cert_pem` and `key_pem` are the self-signed certificate for the
/// name, with the acmeIdentifier extension (RFC 8737 section 3), and its key.
///
/// # Errors
///
/// [`Error`] if the certificate or the key cannot be used.
pub fn open(name: &str, cert_pem: &[u8], key_pem: &[u8]) -> Result<Challenge, Error> {
    // Not `certified_from_pem`: that refuses a certificate with an extension it does not know,
    // and this one is exactly that (the acmeIdentifier is critical).
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let chain = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| Error::Pem(e.to_string()))?;
    if chain.is_empty() {
        return Err(Error::Pem("no certificate in the challenge".into()));
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| Error::Pem(e.to_string()))?;
    let signing = rustls::crypto::ring::sign::any_supported_type(&key).map_err(|e| Error::Pem(e.to_string()))?;
    let cert = Arc::new(CertifiedKey::new(chain, signing));
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    CHALLENGES
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .push(Entry { id, name: name.to_ascii_lowercase(), cert });
    OPEN.fetch_add(1, Ordering::Release);
    Ok(Challenge { id })
}

impl Drop for Challenge {
    fn drop(&mut self) {
        CHALLENGES.write().unwrap_or_else(|e| e.into_inner()).retain(|e| e.id != self.id);
        OPEN.fetch_sub(1, Ordering::Release);
    }
}

/// Whether the client offers `acme-tls/1` and nothing else.
pub(crate) fn only_acme(hello: &ClientHello<'_>) -> bool {
    let Some(mut protocols) = hello.alpn() else { return false };
    protocols.next() == Some(PROTOCOL) && protocols.next().is_none()
}

/// The challenge certificate for the SNI of a validation handshake. `None` when no challenge is
/// open for that name: the handshake is then refused.
pub(crate) fn certificate_for(hello: &ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
    if OPEN.load(Ordering::Acquire) == 0 {
        return None;
    }
    let sni = hello.server_name()?.to_ascii_lowercase();
    CHALLENGES.read().unwrap_or_else(|e| e.into_inner()).iter().find(|e| e.name == sni).map(|e| e.cert.clone())
}

/// The ALPN list of a listener with `alpn`: `acme-tls/1` is added last, so that a client that
/// offers it with others gets one of the others. A listener without ALPN has none.
///
/// Whoever speaks HTTP/1.1 understands a client that names only HTTP/1.0, as `curl -0` does. It would be refused, for
/// it has no name in common with the listener (RFC 7301, section 3.2).
pub(crate) fn with_protocol(alpn: &[&[u8]]) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = alpn.iter().map(|p| p.to_vec()).collect();
    if alpn.contains(&&b"http/1.1"[..]) && !alpn.contains(&&b"http/1.0"[..]) {
        out.push(b"http/1.0".to_vec());
    }
    if !out.is_empty() && !alpn.contains(&PROTOCOL) {
        out.push(PROTOCOL.to_vec());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_protocol_is_added_last_and_only_where_alpn_is_on() {
        let all: Vec<Vec<u8>> = [&b"h2"[..], b"http/1.1", b"http/1.0", PROTOCOL].map(<[u8]>::to_vec).to_vec();
        assert_eq!(with_protocol(&[b"h2", b"http/1.1"]), all);
        assert_eq!(with_protocol(&[b"h2", b"http/1.1", b"http/1.0"]), all);
        assert_eq!(with_protocol(&[b"h2"]), vec![b"h2".to_vec(), PROTOCOL.to_vec()], "only what is named");
        assert!(with_protocol(&[]).is_empty());
        assert_eq!(with_protocol(&[PROTOCOL]), vec![PROTOCOL.to_vec()]);
    }
}
