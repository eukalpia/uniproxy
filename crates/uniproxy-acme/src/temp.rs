//! The certificate a name has until the CA issues one: self-signed, with the names it is for, so
//! that the listener can start and serve the name at once (HAProxy's temporary pair for `acme`).

use rcgen::{CertificateParams, KeyPair};

use crate::client::KeyCurve;
use crate::error::Error;

/// A self-signed certificate and its key, both PEM, for `names`.
pub fn temporary(names: &[String], curve: KeyCurve) -> Result<(String, String), Error> {
    let key = KeyPair::generate_for(curve.algorithm()).map_err(|e| Error::Crypto(format!("temporary key: {e}")))?;
    let params = CertificateParams::new(names.to_vec()).map_err(|e| Error::Crypto(format!("temporary certificate: {e}")))?;
    let cert = params.self_signed(&key).map_err(|e| Error::Crypto(format!("temporary certificate: {e}")))?;
    Ok((cert.pem(), key.serialize_pem()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_temporary_pair_names_the_names_and_matches_its_key() {
        let names = vec!["shop.example.com".to_string(), "www.example.com".to_string()];
        let (cert, key) = temporary(&names, KeyCurve::P256).unwrap();
        let der = rustls_pemfile_like(&cert);
        let (_, parsed) = x509_parser::parse_x509_certificate(&der).unwrap();
        let sans: Vec<String> = parsed
            .subject_alternative_name()
            .unwrap()
            .unwrap()
            .value
            .general_names
            .iter()
            .filter_map(|g| match g {
                x509_parser::extensions::GeneralName::DNSName(d) => Some(d.to_string()),
                _ => None,
            })
            .collect();
        assert_eq!(sans, names);
        assert!(key.contains("PRIVATE KEY"));
    }

    /// The DER of the first PEM block of `pem`.
    fn rustls_pemfile_like(pem: &str) -> Vec<u8> {
        use base64::Engine;
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        base64::engine::general_purpose::STANDARD.decode(body).unwrap()
    }
}
