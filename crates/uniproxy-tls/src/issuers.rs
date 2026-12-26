//! The chains that complete a certificate whose file does not have its own (HAProxy
//! `issuers-chain-path`). Without them most clients would not find the way to a root.

use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;

use crate::error::Error;
use crate::ocsp_der;

/// Chains as they stand in their files, each beginning with the issuer that it is for.
#[derive(Default)]
pub struct Issuers {
    chains: Vec<(CertificateDer<'static>, Vec<u8>)>,
}

impl Issuers {
    /// One file: the issuer, then those above it.
    pub fn add_pem(&mut self, pem: &[u8]) -> Result<(), Error> {
        let first = CertificateDer::pem_slice_iter(pem).next().ok_or(Error::MissingCertificate)?.map_err(|e| Error::Pem(e.to_string()))?;
        self.chains.push((first, pem.to_vec()));
        Ok(())
    }

    /// Puts the chain of its issuer behind a certificate that stands alone in `pem`. The issuer has
    /// signed it: a name that is the same is not enough.
    pub fn complete(&self, pem: &mut Vec<u8>) {
        let mut certs = CertificateDer::pem_slice_iter(pem);
        let (Some(Ok(leaf)), None) = (certs.next(), certs.next()) else { return };
        let Some(cert) = ocsp_der::cert(&leaf) else { return };
        if cert.subject == cert.issuer {
            return;
        }
        if let Some((_, chain)) = self.chains.iter().find(|(issuer, _)| crate::revocation::signed_by(&cert, issuer)) {
            pem.push(b'\n');
            pem.extend_from_slice(chain);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};

    fn authority(name: &str) -> (Issuer<'static, KeyPair>, String) {
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(Vec::new()).unwrap();
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.distinguished_name.push(DnType::CommonName, name);
        let pem = p.self_signed(&key).unwrap().pem();
        (Issuer::new(p, key), pem)
    }

    fn count(pem: &[u8]) -> usize {
        CertificateDer::pem_slice_iter(pem).count()
    }

    #[test]
    fn a_certificate_alone_gets_the_chain_of_the_one_that_signed_it() {
        // Two authorities with one name: only the signature tells them apart.
        let ((issuer, own), (_, namesake)) = (authority("a ca"), authority("a ca"));
        let key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec!["a.test".to_string()]).unwrap().signed_by(&key, &issuer).unwrap().pem();
        let mut issuers = Issuers::default();
        issuers.add_pem(namesake.as_bytes()).unwrap();
        let mut pem = leaf.clone().into_bytes();
        issuers.complete(&mut pem);
        assert_eq!(count(&pem), 1, "the namesake has not signed it");
        issuers.add_pem(format!("{own}{namesake}").as_bytes()).unwrap();
        issuers.complete(&mut pem);
        assert_eq!(count(&pem), 3);
        let whole = pem.clone();
        issuers.complete(&mut pem);
        assert_eq!(pem, whole, "a chain that is there stays as it is");
        let mut root = own.into_bytes();
        issuers.complete(&mut root);
        assert_eq!(count(&root), 1, "who has signed itself needs nobody");
        assert!(issuers.add_pem(b"no certificate").is_err());
    }
}
