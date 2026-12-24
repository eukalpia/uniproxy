//! What `show ssl crl-file` tells about a revocation list. The fields are the ones of
//! `openssl crl -noout -text` that a script can read: version, signature, issuer, the two
//! update times and the number of revoked certificates.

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
