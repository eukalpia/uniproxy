//! When to renew: the Let's Encrypt rule of thumb, which Caddy also uses.

use std::time::{SystemTime, UNIX_EPOCH};

use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;

/// True when the leaf certificate in `cert_pem` should be renewed at `now`.
///
/// The rule: renew once less than one third of the certificate's lifetime remains. With a
/// 90-day certificate that is the last 30 days. Expired certificates renew. So do certificates
/// that cannot be read or have a nonsensical validity window: a broken file should be replaced,
/// not kept.
pub fn needs_renewal(cert_pem: &[u8], now: SystemTime) -> bool {
    let Ok(der) = CertificateDer::from_pem_slice(cert_pem) else {
        return true;
    };
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(&der) else {
        return true;
    };
    let validity = cert.validity();
    let not_before = i128::from(validity.not_before.timestamp());
    let not_after = i128::from(validity.not_after.timestamp());
    let lifetime = not_after - not_before;
    if lifetime <= 0 {
        return true;
    }
    let now = match now.duration_since(UNIX_EPOCH) {
        Ok(d) => i128::from(d.as_secs()),
        // Before 1970 is not a real clock reading; treat it as the epoch.
        Err(_) => 0,
    };
    let remaining = not_after - now;
    // `remaining < lifetime / 3`, written without division so nothing rounds.
    remaining <= 0 || 3 * remaining < lifetime
}

/// The expiry of the leaf certificate in `cert_pem` and the time its renewal is due (seconds
/// since the epoch): `needs_renewal` turns true at that time. `None` if it cannot be read.
pub fn expiry_and_renewal(cert_pem: &[u8]) -> Option<(i64, i64)> {
    let der = CertificateDer::from_pem_slice(cert_pem).ok()?;
    let (_, cert) = x509_parser::parse_x509_certificate(&der).ok()?;
    let not_before = i128::from(cert.validity().not_before.timestamp());
    let not_after = i128::from(cert.validity().not_after.timestamp());
    let lifetime = not_after - not_before;
    if lifetime <= 0 {
        return None;
    }
    // Renewal is due once less than a third remains: not_after - lifetime / 3.
    let renewal = i64::try_from(not_after - lifetime / 3).ok()?;
    Some((i64::try_from(not_after).ok()?, renewal))
}

/// When the certificate in `cert_pem` is to be renewed (seconds since the epoch), if its CA has asked for `picked`,
/// a moment of the window that it suggests. The CA decides within reason: a certificate that is new is left in
/// peace, so that a CA that is wrong does not make a new one every time it is asked, and one that is about to end is not
/// left to its end. `None` if the certificate cannot be read.
pub fn renewal_as_asked(cert_pem: &[u8], picked: i64) -> Option<i64> {
    const DAY: i64 = 24 * 3600;
    let (not_after, by_rule) = expiry_and_renewal(cert_pem)?;
    // (The rule leaves a third.)
    let lifetime = not_after.checked_sub(by_rule)?.checked_mul(3)?;
    let not_before = not_after.checked_sub(lifetime)?;
    let earliest = not_before + DAY.min(lifetime / 10);
    let latest = not_after - lifetime / 6;
    Some(picked.clamp(earliest.min(latest), latest))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;

    // 2030-01-01T00:00:00Z and 2030-04-01T00:00:00Z: a 90-day window (2030 is not a leap year).
    const NOT_BEFORE: u64 = 1_893_456_000;
    const DAY: u64 = 86_400;

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn cert_pem(not_before: u64, not_after: u64) -> Vec<u8> {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["example.test".to_string()]).unwrap();
        params.not_before = unix_to_offset(not_before);
        params.not_after = unix_to_offset(not_after);
        params.self_signed(&key).unwrap().pem().into_bytes()
    }

    fn unix_to_offset(secs: u64) -> time::OffsetDateTime {
        time::OffsetDateTime::from_unix_timestamp(secs as i64).expect("in range")
    }

    #[test]
    fn fresh_certificate_does_not_renew() {
        let pem = cert_pem(NOT_BEFORE, NOT_BEFORE + 90 * DAY);
        assert!(!needs_renewal(&pem, at(NOT_BEFORE)));
        assert!(!needs_renewal(&pem, at(NOT_BEFORE + 59 * DAY)));
    }

    #[test]
    fn renews_once_less_than_a_third_remains() {
        let pem = cert_pem(NOT_BEFORE, NOT_BEFORE + 90 * DAY);
        // Exactly 30 days (a third) left: not yet.
        assert!(!needs_renewal(&pem, at(NOT_BEFORE + 60 * DAY)));
        // One second later: less than a third left.
        assert!(needs_renewal(&pem, at(NOT_BEFORE + 60 * DAY + 1)));
        assert!(needs_renewal(&pem, at(NOT_BEFORE + 89 * DAY)));
    }

    #[test]
    fn expired_certificate_renews() {
        let pem = cert_pem(NOT_BEFORE, NOT_BEFORE + 90 * DAY);
        assert!(needs_renewal(&pem, at(NOT_BEFORE + 90 * DAY)));
        assert!(needs_renewal(&pem, at(NOT_BEFORE + 400 * DAY)));
    }

    #[test]
    fn short_lived_certificate_uses_its_own_lifetime() {
        // Six days, as with short-lived profiles: renew in the last two.
        let pem = cert_pem(NOT_BEFORE, NOT_BEFORE + 6 * DAY);
        assert!(!needs_renewal(&pem, at(NOT_BEFORE + 3 * DAY)));
        assert!(needs_renewal(&pem, at(NOT_BEFORE + 5 * DAY)));
    }

    #[test]
    fn a_ca_decides_within_reason() {
        let pem = cert_pem(NOT_BEFORE, NOT_BEFORE + 90 * DAY);
        let at = |day: i64| NOT_BEFORE as i64 + day * DAY as i64;
        for (picked, day) in [(at(50), 50), (at(70), 70), (at(0), 1), (0, 1), (i64::MIN, 1), (at(80), 75), (i64::MAX, 75)] {
            assert_eq!(renewal_as_asked(&pem, picked), Some(at(day)), "{picked}");
        }
        let short = cert_pem(NOT_BEFORE, NOT_BEFORE + 6 * DAY);
        assert_eq!(renewal_as_asked(&short, at(3)), Some(at(3)));
        assert_eq!(renewal_as_asked(&short, 0), Some(at(6) - 27 * DAY as i64 / 5), "a tenth of it");
        assert_eq!(renewal_as_asked(&short, i64::MAX), Some(at(5)));
        assert_eq!(renewal_as_asked(b"", at(3)), None);
    }

    #[test]
    fn unreadable_input_renews() {
        assert!(needs_renewal(b"", at(NOT_BEFORE)));
        assert!(needs_renewal(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", at(NOT_BEFORE)));
        assert!(needs_renewal(b"not pem at all", at(NOT_BEFORE)));
    }

    #[test]
    fn inverted_validity_window_renews() {
        let pem = cert_pem(NOT_BEFORE + 90 * DAY, NOT_BEFORE);
        assert!(needs_renewal(&pem, at(NOT_BEFORE)));
        assert_eq!(expiry_and_renewal(&pem), None, "inverted validity window has no valid schedule");
    }
}
