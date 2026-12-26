//! The way from a client's certificate up to a CA that its listener trusts. A client may send other certificates as
//! well: the handshake passes over them, and nobody has verified what they say. So the rules are told what stands on
//! the way, and which CA is at its end.

use std::sync::{Arc, OnceLock};

use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, SignatureVerificationAlgorithm, TrustAnchor, UnixTime};
use rustls::server::danger::ClientCertVerifier;
use webpki::{EndEntityCert, KeyUsage, VerifiedPath};

use crate::ocsp_der::{self as der, SEQUENCE};
use crate::revocation::signed_by;

/// So many trusted CAs one above the other are followed.
const MOST_ABOVE: usize = 10;

/// What a listener checks the certificates of its clients with.
#[derive(Debug)]
pub(crate) struct Checks {
    /// The certificates of the CAs, and what the verifier knows of each, in the same order.
    pub cas: Vec<CertificateDer<'static>>,
    pub roots: Arc<RootCertStore>,
    pub algorithms: &'static [&'static dyn SignatureVerificationAlgorithm],
    /// Looks at the revocation lists, too, when there are some.
    pub verifier: Arc<dyn ClientCertVerifier>,
    pub has_lists: bool,
}

/// The certificates that a client has sent, of which its listener has verified the first. The way is looked for when
/// somebody asks, and once.
#[derive(Debug, Clone)]
pub struct ClientChain(Arc<Sent>);

#[derive(Debug)]
struct Sent {
    certs: Vec<CertificateDer<'static>>,
    checks: Arc<Checks>,
    /// When the handshake took them.
    at: UnixTime,
    way: OnceLock<Option<Way>>,
}

#[derive(Debug)]
struct Way {
    chain: Vec<u8>,
    root: Vec<u8>,
}

impl ClientChain {
    pub(crate) fn new(certs: &[CertificateDer<'_>], checks: Arc<Checks>, at: UnixTime) -> ClientChain {
        let certs = certs.iter().map(|c| c.clone().into_owned()).collect();
        ClientChain(Arc::new(Sent { certs, checks, at, way: OnceLock::new() }))
    }

    /// The client's certificate and those that it has sent of the ones above it, one after the other (DER).
    pub fn der(&self) -> Option<&[u8]> {
        Some(&self.way()?.chain)
    }

    /// The name (DER) of the CA at the end of the way.
    pub fn root(&self) -> Option<&[u8]> {
        Some(&self.way()?.root)
    }

    fn way(&self) -> Option<&Way> {
        let Sent { certs, checks, at, way } = &*self.0;
        way.get_or_init(|| checks.way(certs, *at)).as_ref()
    }
}

impl Checks {
    /// The way that the verifier of the listener takes: this is what it does itself, but it does not tell the way.
    fn way(&self, sent: &[CertificateDer<'_>], at: UnixTime) -> Option<Way> {
        let (first, others) = sent.split_first()?;
        let leaf = EndEntityCert::try_from(first).ok()?;
        let is_taken = |path: &VerifiedPath<'_>| {
            if self.has_lists {
                let between: Vec<CertificateDer<'_>> = path.intermediate_certificates().map(|c| c.der()).collect();
                self.verifier.verify_client_cert(first, &between, at).map_err(|_| webpki::Error::CertRevoked)?;
            }
            Ok(())
        };
        let path = leaf
            .verify_for_usage(self.algorithms, &self.roots.roots, others, at, KeyUsage::client_auth(), None, Some(&is_taken))
            .ok()?;
        let mut chain = first.to_vec();
        for cert in path.intermediate_certificates() {
            chain.extend_from_slice(&cert.der());
        }
        let mut root = der::tlv(SEQUENCE, &path.anchor().subject);
        // The verifier stops at the first CA that it trusts. The root is the last one above it.
        let mut ca = self.certificate_of(path.anchor());
        for _ in 0..MOST_ABOVE {
            let Some((raw, cert)) = ca.and_then(|raw| Some((raw, der::cert(raw)?))) else { break };
            root = cert.subject.to_vec();
            if others.contains(raw) {
                chain.extend_from_slice(raw);
            }
            if cert.issuer == cert.subject {
                break;
            }
            ca = self.cas.iter().find(|c| signed_by(&cert, c));
        }
        Some(Way { chain, root })
    }

    fn certificate_of(&self, anchor: &TrustAnchor<'_>) -> Option<&CertificateDer<'static>> {
        self.roots.roots.iter().zip(&self.cas).find(|(known, _)| *known == anchor).map(|(_, ca)| ca)
    }
}

#[cfg(test)]
mod tests;
