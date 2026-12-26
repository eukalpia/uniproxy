//! TLS-ALPN-01 (RFC 8737): the self-signed certificate that answers the CA's validation handshake.

use std::net::IpAddr;

use rcgen::{CertificateParams, CustomExtension, KeyPair};
use ring::digest::{SHA256, digest};

use crate::error::Error;

/// The certificate for `name` with the acmeIdentifier extension of the SHA-256 of the key
/// authorization, and its key, both PEM. The extension is critical (RFC 8737 section 3).
pub(crate) fn challenge_pair(name: &str, key_authorization: &str) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let key = KeyPair::generate().map_err(|e| Error::Crypto(format!("challenge key: {e}")))?;
    let d = digest(&SHA256, key_authorization.as_bytes());
    let mut params = CertificateParams::new(vec![name.to_string()]).map_err(|e| Error::Crypto(format!("challenge: {e}")))?;
    params.custom_extensions.push(CustomExtension::new_acme_identifier(d.as_ref()));
    let cert = params.self_signed(&key).map_err(|e| Error::Crypto(format!("challenge certificate: {e}")))?;
    Ok((cert.pem().into_bytes(), key.serialize_pem().into_bytes()))
}

/// What the CA calls the listener in the handshake for `name`: an IP address goes by its name in the reverse
/// zone, for a server name is never an address (RFC 8738, 6).
pub(crate) fn server_name(name: &str) -> String {
    match name.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            let [a, b, c, d] = ip.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        Ok(IpAddr::V6(ip)) => {
            let digits = ip.octets().into_iter().rev().map(|b| format!("{:x}.{:x}.", b & 15, b >> 4));
            format!("{}ip6.arpa", digits.collect::<String>())
        }
        Err(_) => name.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_has_the_name_of_the_reverse_zone() {
        assert_eq!(server_name("192.0.2.1"), "1.2.0.192.in-addr.arpa");
        assert_eq!(server_name("2001:db8::1"), "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa");
        assert_eq!(server_name("a.test"), "a.test");
    }

    #[test]
    fn the_pair_carries_the_digest_as_a_critical_extension() {
        let (cert, key) = challenge_pair("app.example.com", "tok.thumb").unwrap();
        use rustls_pki_types::{CertificateDer, pem::PemObject};
        let der = CertificateDer::pem_slice_iter(&cert).next().unwrap().unwrap();
        let d = digest(&SHA256, b"tok.thumb");
        let mut want = vec![0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1f, 0x01, 0x01, 0xff, 0x04, 0x22, 0x04, 0x20];
        want.extend_from_slice(d.as_ref());
        assert!(der.windows(want.len()).any(|w| w == want.as_slice()));
        assert!(std::str::from_utf8(&key).unwrap().contains("PRIVATE KEY"));
    }
}
