//! The chains that complete a certificate whose file does not have its own (HAProxy
//! `issuers-chain-path`). Without them most clients would not find the way to a root.

use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;

use crate::error::Error;
use crate::ocsp_der;

/// The chains of all files, in their order.
#[derive(Default)]
pub struct Issuers {
    chains: Vec<Chain>,
}

/// A chain as it stands in its file, beginning with the issuer that it is for.
struct Chain {
    issuer: CertificateDer<'static>,
    pem: Vec<u8>,
    /// When the first of its certificates ends, in seconds since the epoch.
    ends: i64,
}

impl Issuers {
    /// One file: the issuer, then those above it. `Err`: one of them cannot be read.
    pub fn add_pem(&mut self, pem: &[u8]) -> Result<(), Error> {
        let certs: Vec<_> = CertificateDer::pem_slice_iter(pem).collect::<Result<_, _>>().map_err(|e| Error::Pem(e.to_string()))?;
        let ends = certs.iter().filter_map(|der| Some(ocsp_der::cert(der)?.not_after)).min().unwrap_or(i64::MAX);
        let issuer = certs.into_iter().next().ok_or(Error::MissingCertificate)?;
        self.chains.push(Chain { issuer, pem: pem.to_vec(), ends });
        Ok(())
    }

    /// Puts the chain of its issuer behind a certificate that stands alone in `pem`. The issuer has
    /// signed it: a name that is the same is not enough. An issuer may have several (it was signed by more than one
    /// itself): the first that has not ended is taken.
    pub fn complete(&self, pem: &mut Vec<u8>) {
        self.complete_at(pem, crate::cert::now_secs());
    }

    fn complete_at(&self, pem: &mut Vec<u8>, now: i64) {
        let mut certs = CertificateDer::pem_slice_iter(pem);
        let (Some(Ok(leaf)), None) = (certs.next(), certs.next()) else { return };
        let Some(cert) = ocsp_der::cert(&leaf) else { return };
        if cert.subject == cert.issuer {
            return;
        }
        let own = || self.chains.iter().filter(|chain| crate::revocation::signed_by(&cert, &chain.issuer));
        if let Some(chain) = own().find(|chain| chain.ends > now).or_else(|| own().next()) {
            pem.push(b'\n');
            pem.extend_from_slice(&chain.pem);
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

    /// An issuer that two others have signed.
    #[test]
    fn a_chain_that_has_ended_makes_room_for_the_next_one() {
        let of = |year: i32, above: &(Issuer<'static, KeyPair>, String), key: &KeyPair| {
            let mut p = CertificateParams::new(Vec::new()).unwrap();
            p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            p.distinguished_name.push(DnType::CommonName, "signed twice");
            p.not_after = rcgen::date_time_ymd(year, 1, 1);
            let pem = p.signed_by(key, &above.0).unwrap().pem();
            (Issuer::new(p, KeyPair::from_pem(&key.serialize_pem()).unwrap()), pem)
        };
        let (key, old, new) = (KeyPair::generate().unwrap(), authority("old"), authority("new"));
        let ((issuer, first), (_, second)) = (of(2030, &old, &key), of(2040, &new, &key));
        let leaf = CertificateParams::new(vec!["a.test".to_string()]).unwrap().signed_by(&KeyPair::generate().unwrap(), &issuer).unwrap().pem();
        let mut issuers = Issuers::default();
        for chain in [&first, &second] {
            issuers.add_pem(chain.as_bytes()).unwrap();
        }
        // The order of the files decides, as long as it can.
        for (year, chain) in [(2029, &first), (2031, &second), (2041, &first)] {
            let mut pem = leaf.clone().into_bytes();
            issuers.complete_at(&mut pem, rcgen::date_time_ymd(year, 1, 1).unix_timestamp());
            assert!(pem.ends_with(chain.as_bytes()) && count(&pem) == 2, "{year}");
        }
        // Above an issuer that lives there may be one that does not.
        let mut issuers = Issuers::default();
        issuers.add_pem(format!("{second}{first}").as_bytes()).unwrap();
        assert_eq!(issuers.chains[0].ends, rcgen::date_time_ymd(2030, 1, 1).unix_timestamp());
    }

    #[test]
    fn a_file_with_a_part_that_cannot_be_read_is_refused() {
        let ((_, one), (_, two)) = (authority("one"), authority("two"));
        let mut issuers = Issuers::default();
        assert!(issuers.add_pem(format!("{one}{}", two.replacen("MI", "M!", 1)).as_bytes()).is_err());
        assert!(issuers.add_pem(format!("{one}{}", &two[..two.len() / 2]).as_bytes()).is_err());
        assert!(issuers.chains.is_empty());
        issuers.add_pem(format!("{one}{two}").as_bytes()).unwrap();
    }
}
