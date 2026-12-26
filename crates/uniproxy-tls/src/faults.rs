//! The errors in the certificates of clients that a listener lets pass (`crt-ignore-err`, `ca-ignore-err`), by the
//! numbers and the names that OpenSSL has for them, and what was found in the certificate of one client.

use std::ops::BitOr;

pub(crate) const UNSPECIFIED: u8 = 1;
pub(crate) const NO_LIST: u8 = 3;
pub(crate) const BAD_SIGNATURE: u8 = 7;
pub(crate) const LIST_BAD_SIGNATURE: u8 = 8;
pub(crate) const NOT_YET_VALID: u8 = 9;
pub(crate) const EXPIRED: u8 = 10;
pub(crate) const LIST_EXPIRED: u8 = 12;
pub(crate) const SELF_SIGNED: u8 = 18;
pub(crate) const SELF_SIGNED_CA: u8 = 19;
pub(crate) const UNKNOWN_ISSUER: u8 = 20;
pub(crate) const UNPROVEN: u8 = 21;
pub(crate) const REVOKED: u8 = 23;
pub(crate) const PURPOSE: u8 = 26;

/// The errors that can be told from each other here, without the `X509_V_ERR_` before the names.
const NAMES: &[(u8, &str)] = &[
    (NO_LIST, "UNABLE_TO_GET_CRL"),
    (BAD_SIGNATURE, "CERT_SIGNATURE_FAILURE"),
    (LIST_BAD_SIGNATURE, "CRL_SIGNATURE_FAILURE"),
    (NOT_YET_VALID, "CERT_NOT_YET_VALID"),
    (EXPIRED, "CERT_HAS_EXPIRED"),
    (LIST_EXPIRED, "CRL_HAS_EXPIRED"),
    (SELF_SIGNED, "DEPTH_ZERO_SELF_SIGNED_CERT"),
    (SELF_SIGNED_CA, "SELF_SIGNED_CERT_IN_CHAIN"),
    (UNKNOWN_ISSUER, "UNABLE_TO_GET_ISSUER_CERT_LOCALLY"),
    (UNPROVEN, "UNABLE_TO_VERIFY_LEAF_SIGNATURE"),
    (REVOKED, "CERT_REVOKED"),
    (PURPOSE, "INVALID_PURPOSE"),
];

/// A set of errors.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct CertErrors(u128);

impl CertErrors {
    pub const NONE: CertErrors = CertErrors(0);
    /// Whatever is wrong, also what has no name here.
    pub const ALL: CertErrors = CertErrors(u128::MAX);

    /// `all`, a number, or a name with `X509_V_ERR_` before it or without. `None`: not an error that is told
    /// apart from others here.
    pub fn read(word: &str) -> Option<CertErrors> {
        if word == "all" {
            return Some(CertErrors::ALL);
        }
        let name = word.strip_prefix("X509_V_ERR_").unwrap_or(word);
        NAMES.iter().find(|(code, n)| *n == name || word.parse() == Ok(*code)).map(|(code, _)| CertErrors::of(*code))
    }

    /// Every name that [`read`](Self::read) knows.
    pub fn known() -> impl Iterator<Item = &'static str> {
        std::iter::once("all").chain(NAMES.iter().map(|(_, name)| *name))
    }

    pub(crate) fn of(code: u8) -> CertErrors {
        CertErrors(1u128.checked_shl(u32::from(code)).unwrap_or(0))
    }

    pub fn is_none(self) -> bool {
        self == CertErrors::NONE
    }

    pub(crate) fn has(self, code: u8) -> bool {
        self.0 & CertErrors::of(code).0 != 0
    }

    pub(crate) fn bytes(self) -> [u8; 16] {
        self.0.to_be_bytes()
    }

    pub fn names(self) -> Vec<&'static str> {
        if self == CertErrors::ALL {
            return vec!["all"];
        }
        NAMES.iter().filter(|(code, _)| self.has(*code)).map(|(_, name)| *name).collect()
    }
}

impl BitOr for CertErrors {
    type Output = CertErrors;

    fn bitor(self, other: CertErrors) -> CertErrors {
        CertErrors(self.0 | other.0)
    }
}

impl std::fmt::Debug for CertErrors {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set().entries(self.names()).finish()
    }
}

/// The errors of clients' certificates that keep nobody out. Nothing, if the operator does not say so.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Ignored {
    /// Those of the client's own certificate (`crt-ignore-err`).
    pub leaf: CertErrors,
    /// Those of the certificates above it (`ca-ignore-err`).
    pub ca: CertErrors,
}

impl Ignored {
    pub fn is_none(&self) -> bool {
        *self == Ignored::default()
    }
}

/// What is wrong with a certificate that was let pass. All of it is 0 for a good one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Faults {
    /// The first error of the client's own certificate (`ssl_c_err`).
    pub leaf: u8,
    /// The first one above it (`ssl_c_ca_err`), and how far above (`ssl_c_ca_err_depth`).
    pub ca: u8,
    pub ca_depth: u8,
    /// The last one that was found (`ssl_c_verify`).
    pub last: u8,
}

impl Faults {
    /// `found`: the depth and the code of each, in the order in which OpenSSL comes to them.
    pub(crate) fn of(found: &[(u8, u8)]) -> Faults {
        let first = |at_leaf: bool| found.iter().find(|(depth, _)| (*depth == 0) == at_leaf).copied().unwrap_or_default();
        let (ca_depth, ca) = first(false);
        Faults { leaf: first(true).1, ca, ca_depth, last: found.last().map_or(0, |(_, code)| *code) }
    }

    pub fn is_none(&self) -> bool {
        *self == Faults::default()
    }

    pub(crate) fn bytes(self) -> [u8; 4] {
        [self.leaf, self.ca, self.ca_depth, self.last]
    }

    pub(crate) fn of_bytes([leaf, ca, ca_depth, last]: [u8; 4]) -> Faults {
        Faults { leaf, ca, ca_depth, last }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_error_is_read_by_its_name_and_by_its_number() {
        let expired = CertErrors::of(EXPIRED);
        for word in ["X509_V_ERR_CERT_HAS_EXPIRED", "CERT_HAS_EXPIRED", "10"] {
            assert_eq!(CertErrors::read(word), Some(expired), "{word}");
        }
        for word in ["", "0", "1", "104", "-1", "cert_has_expired", "X509_V_OK", "ALL", "X509_V_ERR_", "200"] {
            assert_eq!(CertErrors::read(word), None, "{word}");
        }
        for name in CertErrors::known() {
            assert_eq!(CertErrors::read(name).unwrap().names(), [name]);
        }
    }

    #[test]
    fn a_set_has_what_was_put_in_and_no_more() {
        let set = CertErrors::of(EXPIRED) | CertErrors::of(REVOKED);
        assert!(set.has(EXPIRED) && set.has(REVOKED) && !set.has(UNKNOWN_ISSUER) && !set.has(0) && !set.has(255));
        assert_eq!(format!("{set:?}"), r#"{"CERT_HAS_EXPIRED", "CERT_REVOKED"}"#);
        assert!((1..=127).all(|code| CertErrors::ALL.has(code) && !CertErrors::NONE.has(code)));
    }

    #[test]
    fn the_first_error_of_each_kind_and_the_last_of_all_are_told() {
        let found = [(1, 19), (0, 23), (2, 10), (0, 10)];
        assert_eq!(Faults::of(&found), Faults { leaf: 23, ca: 19, ca_depth: 1, last: 10 });
        assert_eq!(Faults::of(&[]), Faults::default());
        let faults = Faults::of(&found);
        assert_eq!(Faults::of_bytes(faults.bytes()), faults);
    }
}
