//! Why a server's TLS handshake failed, in words that say what to do about it. rustls prints
//! some of these as pages of numbers.

use std::io;

use rustls::{CertificateError, Error};

/// Longest text taken over from the library or from the server's certificate.
const MOST: usize = 200;

/// Replaces a rustls error inside `e` with a sentence; other errors stay as they are.
pub(crate) fn explained(e: io::Error) -> io::Error {
    match e.get_ref().and_then(|inner| inner.downcast_ref::<Error>()) {
        Some(tls) => io::Error::new(e.kind(), reason(tls)),
        None => e,
    }
}

fn reason(e: &Error) -> String {
    match e {
        Error::InvalidCertificate(c) => certificate(c),
        Error::AlertReceived(alert) => format!("TLS: the server refused the handshake ({alert:?})"),
        Error::InvalidMessage(_) => "TLS: the server's answer is not TLS (does it speak plain HTTP?)".into(),
        other => format!("TLS: {}", short(other)),
    }
}

fn certificate(e: &CertificateError) -> String {
    use CertificateError as C;
    let what = match e {
        C::UnknownIssuer => "is not signed by a CA that is trusted here (a private CA goes into backend_tls.ca)".into(),
        C::NotValidForName | C::NotValidForNameContext { .. } => {
            format!("is for another name (backend_tls.sni sets the name to expect): {}", short(e))
        }
        C::Expired | C::ExpiredContext { .. } => "has expired".into(),
        C::Revoked => "has been revoked, says the list of its CA in backend_tls.crl".into(),
        // (HAProxy refuses it as well: nobody can tell any more whether it is revoked.)
        C::ExpiredRevocationListContext { next_update, .. } => {
            let end = i64::try_from(next_update.as_secs()).map(crate::info::asn1_time).unwrap_or_default();
            format!("is refused because the revocation list of its CA is out of date since {end}: put a new one into backend_tls.crl and reload")
        }
        C::ExpiredRevocationList => {
            "is refused because the revocation list of its CA is out of date: put a new one into backend_tls.crl and reload".into()
        }
        C::UnknownRevocationStatus => "is refused because backend_tls.crl has no revocation list of the CA that signed it".into(),
        C::NotValidYet | C::NotValidYetContext { .. } => "is not valid yet (is the clock right?)".into(),
        // Without these the default names the key by its bytes.
        C::UnsupportedSignatureAlgorithmContext { .. } | C::UnsupportedSignatureAlgorithmForPublicKeyContext { .. } => {
            "has a key or a signature of a kind that is not supported (RSA, ECDSA on a named curve and Ed25519 are)".into()
        }
        C::Other(o) if o.to_string().contains("CaUsedAsEndEntity") => {
            "is a CA certificate; a server needs one of its own (basicConstraints CA:FALSE)".into()
        }
        other => format!("is not acceptable: {}", short(other)),
    };
    format!("TLS: the server's certificate {what}")
}

fn short(e: &dyn std::fmt::Display) -> String {
    let text = e.to_string();
    match text.char_indices().nth(MOST) {
        Some((cut, _)) => format!("{}…", &text[..cut]),
        None => text,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn said(e: Error) -> String {
        explained(io::Error::new(io::ErrorKind::InvalidData, e)).to_string()
    }

    #[test]
    fn a_reason_says_what_to_do() {
        for (error, part) in [
            (Error::InvalidCertificate(CertificateError::UnknownIssuer), "backend_tls.ca"),
            (Error::InvalidCertificate(CertificateError::NotValidForName), "backend_tls.sni"),
            (Error::InvalidCertificate(CertificateError::Expired), "has expired"),
            (Error::InvalidCertificate(CertificateError::Revoked), "backend_tls.crl"),
            (Error::InvalidCertificate(CertificateError::ExpiredRevocationList), "out of date"),
            (Error::InvalidCertificate(CertificateError::UnknownRevocationStatus), "no revocation list"),
            (Error::AlertReceived(rustls::AlertDescription::HandshakeFailure), "HandshakeFailure"),
            (Error::InvalidMessage(rustls::InvalidMessage::InvalidContentType), "plain HTTP"),
        ] {
            let text = said(error);
            assert!(text.contains(part), "{text}");
        }
    }

    #[test]
    fn a_reason_is_short_whatever_the_certificate_holds() {
        let long = Error::General("я".repeat(5000));
        assert!(said(long).chars().count() < 300);
        let key = CertificateError::UnsupportedSignatureAlgorithmForPublicKeyContext {
            signature_algorithm_id: vec![6; 500],
            public_key_algorithm_id: vec![6; 500],
        };
        let text = said(Error::InvalidCertificate(key));
        assert!(text.len() < 250 && text.contains("not supported"), "{text}");
    }

    #[test]
    fn other_errors_stay() {
        let e = explained(io::Error::from(io::ErrorKind::ConnectionReset));
        assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
    }
}
