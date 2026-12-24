//! What `show ssl cert` tells about a certificate: the fields of `show_cert_detail` in HAProxy's
//! `ssl_ckch.c`, in the same spelling. Nothing here reads a private key.

use rustls::pki_types::CertificateDer;
use uniproxy_time::{Civil, month_abbr};
use x509_parser::prelude::{GeneralName, X509Certificate, X509Name};

/// The printed fields of one certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Details {
    /// Upper-case hex of the serial number bytes, without separators.
    pub serial: String,
    pub not_before: String,
    pub not_after: String,
    /// `DNS:a.example, DNS:b.example`, as HAProxy prints the subject alternative names.
    pub sans: String,
    /// `RSA2048`, `EC256`.
    pub algorithm: String,
    /// Upper-case hex of the SHA-1 digest of the DER certificate, without separators.
    pub sha1: String,
    /// `/C=US/CN=example.org`, as `X509_NAME_oneline` prints it.
    pub subject: String,
    pub issuer: String,
}

/// Reads the fields of a DER certificate. A certificate that does not parse gives empty fields
/// (it has been checked when it was loaded, so this does not happen in practice).
pub fn describe(der: &CertificateDer<'_>) -> Details {
    let sha1 = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, der.as_ref());
    let mut details = Details {
        serial: String::new(),
        not_before: String::new(),
        not_after: String::new(),
        sans: String::new(),
        algorithm: String::new(),
        sha1: hex(sha1.as_ref()),
        subject: String::new(),
        issuer: String::new(),
    };
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(der.as_ref()) else {
        return details;
    };
    details.serial = hex(cert.raw_serial());
    let validity = cert.validity();
    details.not_before = asn1_time(validity.not_before.timestamp());
    details.not_after = asn1_time(validity.not_after.timestamp());
    details.sans = sans(&cert);
    details.algorithm = algorithm(&cert);
    details.subject = name(cert.subject());
    details.issuer = name(cert.issuer());
    details
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

fn sans(cert: &X509Certificate<'_>) -> String {
    let Ok(Some(ext)) = cert.subject_alternative_name() else {
        return String::new();
    };
    ext.value
        .general_names
        .iter()
        .filter_map(|g| match g {
            GeneralName::DNSName(n) => Some(format!("DNS:{n}")),
            GeneralName::IPAddress(bytes) => Some(match bytes.len() {
                4 => format!("IP Address:{}", std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3])),
                _ => "IP Address:?".to_string(),
            }),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The key of a certificate as `RSA2048` or `EC256`; empty if the certificate is unreadable.
pub fn key_algorithm(der: &[u8]) -> String {
    x509_parser::parse_x509_certificate(der).map(|(_, cert)| algorithm(&cert)).unwrap_or_default()
}

fn algorithm(cert: &X509Certificate<'_>) -> String {
    let key = cert.public_key();
    let bits = match key.parsed() {
        Ok(k) => k.key_size(),
        Err(_) => 0,
    };
    let family = match key.algorithm.algorithm.to_id_string().as_str() {
        "1.2.840.113549.1.1.1" => "RSA",
        "1.2.840.10045.2.1" => "EC",
        "1.2.840.10040.4.1" => "DSA",
        _ => "UNKNOWN",
    };
    format!("{family}{bits}")
}

/// `/C=US/O=Example/CN=example.org`. Attribute types without a short name print their OID.
pub(crate) fn name(n: &X509Name<'_>) -> String {
    let mut out = String::new();
    for attr in n.iter_attributes() {
        let key = match attr.attr_type().to_id_string().as_str() {
            "2.5.4.3" => "CN".to_string(),
            "2.5.4.6" => "C".to_string(),
            "2.5.4.7" => "L".to_string(),
            "2.5.4.8" => "ST".to_string(),
            "2.5.4.10" => "O".to_string(),
            "2.5.4.11" => "OU".to_string(),
            "1.2.840.113549.1.9.1" => "emailAddress".to_string(),
            other => other.to_string(),
        };
        let value = attr.as_str().unwrap_or("?");
        out.push('/');
        out.push_str(&key);
        out.push('=');
        out.push_str(value);
    }
    out
}

/// `Apr  1 07:40:53 2021 GMT`, the form of `ASN1_TIME_print`.
pub(crate) fn asn1_time(secs: i64) -> String {
    let c = Civil::at(secs);
    format!("{} {:>2} {:02}:{:02}:{:02} {} GMT", month_abbr(c.month), c.day, c.hour, c.minute, c.second, c.year)
}

#[cfg(test)]
mod tests {
    use super::{asn1_time, describe};
    use rustls::pki_types::CertificateDer;

    #[test]
    fn a_certificate_is_described_with_its_names_key_and_digest() {
        let ck = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
        let der = CertificateDer::from(ck.cert.der().to_vec());
        let d = describe(&der);
        assert_eq!(d.sans, "DNS:a.test");
        assert_eq!(d.algorithm, "EC256");
        assert_eq!(d.sha1.len(), 40);
        assert!(d.sha1.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase()));
        assert!(d.not_after.ends_with(" GMT"), "{}", d.not_after);
        assert!(d.subject.starts_with("/CN="), "{}", d.subject);
        assert_eq!(d.issuer, d.subject, "self-signed");
    }

    #[test]
    fn times_are_printed_as_asn1_print_does() {
        // 2021-04-01 07:40:53 UTC
        assert_eq!(asn1_time(1_617_262_853), "Apr  1 07:40:53 2021 GMT");
        assert_eq!(asn1_time(0), "Jan  1 00:00:00 1970 GMT");
        // 2048-08-17 07:40:53 UTC
        assert_eq!(asn1_time(2_481_262_853), "Aug 17 07:40:53 2048 GMT");
    }
}
