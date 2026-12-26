//! What `show ssl crl-file` tells about a revocation list. The fields are the ones of
//! `openssl crl -noout -text` that a script can read: version, signature, issuer, the two
//! update times and the number of revoked certificates.

use rustls::pki_types::CertificateRevocationListDer;
use x509_parser::objects::{oid2sn, oid_registry};

use crate::info::{asn1_time, name};
use crate::trust::CrlDetails;

/// The fields of one DER revocation list. A list that does not parse gives empty fields; the
/// configuration only reads lists that parse (`crls_from_pem`).
pub fn describe(der: &[u8]) -> CrlDetails {
    let Ok((_, crl)) = x509_parser::parse_x509_crl(der) else {
        return CrlDetails {
            version: 0,
            signature: String::new(),
            issuer: String::new(),
            last_update: String::new(),
            next_update: String::new(),
            revoked: 0,
        };
    };
    let signature = oid2sn(&crl.signature_algorithm.algorithm, oid_registry())
        .map_or_else(|_| crl.signature_algorithm.algorithm.to_id_string(), str::to_string);
    CrlDetails {
        // The version is written as a number from 0: 1 is version 2 of the X.509 CRL format.
        version: crl.version().map_or(1, |v| v.0 + 1),
        signature,
        issuer: name(crl.issuer()),
        last_update: asn1_time(crl.last_update().timestamp()),
        next_update: crl.next_update().map(|t| asn1_time(t.timestamp())).unwrap_or_default(),
        revoked: crl.iter_revoked_certificates().count(),
    }
}

/// Until when the revocation lists of each CA are current. A handshake takes no certificate of a CA whose list
/// is too old, and a session that is resumed shows no certificate again, so it has to end by then.
#[derive(Debug, Default)]
pub(crate) struct Terms {
    /// The name of the CA as DER, and the last second (Unix) of its list.
    lists: Vec<(Vec<u8>, u64)>,
    /// One of the lists cannot be read here: it may be that of any CA.
    unreadable: bool,
}

impl Terms {
    pub fn of(lists: &[CertificateRevocationListDer<'_>]) -> Terms {
        let mut terms = Terms::default();
        for der in lists {
            let Ok((_, list)) = x509_parser::parse_x509_crl(der) else {
                terms.unreadable = true;
                continue;
            };
            // (At the very time of the next update the list is too old already.)
            let until = list.next_update().map_or(0, |t| u64::try_from(t.timestamp()).unwrap_or(0).saturating_sub(1));
            terms.lists.push((list.issuer().as_raw().to_vec(), until));
        }
        terms
    }

    /// The last second in which all of the lists are current.
    pub fn earliest(&self) -> u64 {
        if self.unreadable { 0 } else { self.lists.iter().map(|(_, until)| *until).min().unwrap_or(u64::MAX) }
    }

    /// The last second in which the lists of the CA `name` are current. `u64::MAX`: it has none.
    pub fn until(&self, name: &[u8]) -> u64 {
        if self.unreadable {
            return 0;
        }
        self.lists.iter().filter(|(issuer, _)| issuer == name).map(|(_, until)| *until).min().unwrap_or(u64::MAX)
    }
}
