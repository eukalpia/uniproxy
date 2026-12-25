//! Who a peer is, from the certificate it shows over TLS. The section's CA signs the certificates
//! of all members, so a valid certificate alone does not name a member: its holder must be the
//! member that the handshake names.

use x509_parser::extensions::GeneralName;
use x509_parser::prelude::FromDer;
use x509_parser::certificate::X509Certificate;

/// The names a client certificate identifies its holder by, in lower case: its DNS names (subject
/// alternative names), or else its common names (RFC 6125 section 6.4.4). Empty when the
/// certificate does not parse or names nobody.
pub fn certificate_names(der: &[u8]) -> Vec<String> {
    let Ok((_, cert)) = X509Certificate::from_der(der) else {
        return Vec::new();
    };
    let mut dns = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            if let GeneralName::DNSName(n) = name {
                dns.push(n.to_ascii_lowercase());
            }
        }
    }
    if !dns.is_empty() {
        return dns;
    }
    cert.subject()
        .iter_common_name()
        .filter_map(|cn| cn.as_str().ok())
        .map(str::to_ascii_lowercase)
        .collect()
}
