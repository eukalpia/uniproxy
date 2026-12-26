//! ACME Renewal Information (RFC 9773): the CA says when a certificate is to be renewed. It spreads the work over
//! time that way, and calls clients early when it has to revoke. A CA that does not know this has no
//! `renewalInfo` in its directory, and then the rule of [`crate::renewal`] holds alone.

use std::time::Duration;

use ring::rand::SecureRandom;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use serde_json::Value;
use uniproxy_tls::RootsChoice;
use x509_parser::extensions::ParsedExtension;

use crate::error::Error;
use crate::http::{HttpClient, Url, parse_url};
use crate::jws::b64;
use crate::parse::{parse_json, retry_after_secs, status_error, str_field};

/// When to ask again if the CA does not say it, or does not answer.
pub const ASK_AGAIN: Duration = Duration::from_secs(6 * 3600);
/// The CA is asked no more often and no less often than this, whatever it says.
const LIMITS: (u64, u64) = (60, 24 * 3600);
const MOST_EXPLAINED: usize = 200;

/// The time in which the CA wants a certificate to be renewed, in seconds since the epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Window {
    pub start: i64,
    pub end: i64,
    /// Until it is worth asking again.
    pub ask_again: Duration,
    /// A page that says why, if the CA gives one.
    pub explanation: Option<String>,
}

impl Window {
    /// A moment of it, by chance: not all clients of a CA come at once.
    pub fn pick(&self) -> i64 {
        let mut random = [0; 8];
        // (Without random numbers it is the beginning.)
        let _ = ring::rand::SystemRandom::new().fill(&mut random);
        let len = self.end.abs_diff(self.start).max(1);
        self.start.saturating_add_unsigned(u64::from_be_bytes(random) % len)
    }
}

/// Where a CA tells it.
pub struct RenewalInfo {
    http: HttpClient,
    url: Url,
}

impl RenewalInfo {
    /// Looks into the directory of the CA. `None`: it does not have this.
    ///
    /// # Errors
    ///
    /// Of the way there, and for a directory that is none.
    pub async fn of(directory_url: &str, roots: RootsChoice, timeout: Duration) -> Result<Option<RenewalInfo>, Error> {
        let directory = parse_url(directory_url)?;
        let http = HttpClient::new(roots, timeout)?.of_ca(&directory);
        let resp = http.request("GET", &directory, &[], None).await?;
        if resp.status != 200 {
            return Err(status_error(&resp));
        }
        match parse_json(&resp.body)?.get("renewalInfo").and_then(Value::as_str) {
            Some(url) => Ok(Some(RenewalInfo { url: parse_url(url)?, http })),
            None => Ok(None),
        }
    }

    /// The window for the certificate with this [`certificate_id`].
    ///
    /// # Errors
    ///
    /// Of the way there, and for an answer that names no time.
    pub async fn ask(&self, id: &str) -> Result<Window, Error> {
        let resp = self.http.request("GET", &self.url.below(&format!("/{id}")), &[], None).await?;
        if resp.status != 200 {
            return Err(status_error(&resp));
        }
        read_window(&resp.body, resp.header("retry-after"))
    }
}

pub(crate) fn read_window(body: &[u8], retry_after: Option<&str>) -> Result<Window, Error> {
    let v = parse_json(body)?;
    let window = v.get("suggestedWindow").ok_or_else(|| Error::Protocol("no suggestedWindow".into()))?;
    let time = |key: &str| {
        let text = str_field(window, key)?;
        parse_time(text).ok_or_else(|| Error::Protocol(format!("suggestedWindow.{key} is no time")))
    };
    let (start, end) = (time("start")?, time("end")?);
    if end <= start {
        return Err(Error::Protocol("suggestedWindow ends before it begins".into()));
    }
    let ask_again = retry_after.and_then(retry_after_secs).map_or(ASK_AGAIN, |s| Duration::from_secs(s.clamp(LIMITS.0, LIMITS.1)));
    let is_url = |u: &&str| u.len() <= MOST_EXPLAINED && u.starts_with("https://") && u.bytes().all(|b| b.is_ascii_graphic());
    let explanation = v.get("explanationURL").and_then(Value::as_str).filter(is_url).map(str::to_owned);
    Ok(Window { start, end, ask_again, explanation })
}

/// `2025-01-02T04:00:00Z` (RFC 3339), with a fraction of the second or another offset if there is one.
fn parse_time(text: &str) -> Option<i64> {
    let (date, rest) = text.split_at_checked(19)?;
    let b = date.as_bytes();
    if !(b[4] == b'-' && b[7] == b'-' && matches!(b[10], b'T' | b't' | b' ') && b[13] == b':' && b[16] == b':') {
        return None;
    }
    let number = |t: &str| t.bytes().all(|b| b.is_ascii_digit()).then(|| t.parse::<u32>().ok()).flatten();
    let of = |from: usize, to: usize| number(date.get(from..to)?);
    // (A leap second is the one after it.)
    let secs = uniproxy_time::unix_secs(i64::from(of(0, 4)?), of(5, 7)?, of(8, 10)?, of(11, 13)?, of(14, 16)?, of(17, 19)?.min(59))?;
    let offset = match rest.strip_prefix('.') {
        Some(fraction) => {
            let digits = fraction.bytes().take_while(u8::is_ascii_digit).count();
            if digits == 0 {
                return None;
            }
            &fraction[digits..]
        }
        None => rest,
    };
    if offset.eq_ignore_ascii_case("z") {
        return Some(secs);
    }
    let (sign, hm) = offset.split_at_checked(1)?;
    let (h, m) = hm.split_once(':').filter(|(h, m)| h.len() == 2 && m.len() == 2)?;
    let ahead = i64::from(number(h).filter(|h| *h < 24)? * 3600 + number(m).filter(|m| *m < 60)? * 60);
    match sign {
        "+" => Some(secs - ahead),
        "-" => Some(secs + ahead),
        _ => None,
    }
}

/// How a CA knows a certificate (RFC 9773, 4.1): the id of the key that has signed it, and its number. `None` if the
/// first certificate of `cert_pem` cannot be read or does not name that key.
pub fn certificate_id(cert_pem: &[u8]) -> Option<String> {
    let der = CertificateDer::from_pem_slice(cert_pem).ok()?;
    let (_, cert) = x509_parser::parse_x509_certificate(&der).ok()?;
    let key = cert.extensions().iter().find_map(|e| match e.parsed_extension() {
        ParsedExtension::AuthorityKeyIdentifier(aki) => aki.key_identifier.as_ref().map(|k| k.0),
        _ => None,
    })?;
    Some(format!("{}.{}", b64(key), b64(cert.raw_serial())))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyIdMethod, KeyPair, SerialNumber};

    /// A certificate as that of the example in RFC 9773, 4.1.
    pub(crate) fn example() -> String {
        let mut ca = CertificateParams::new(vec!["ca.test".to_string()]).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let id = [0x69, 0x88, 0x5B, 0x6B, 0x87, 0x46, 0x40, 0x41, 0xE1, 0xB3, 0x7B, 0x84, 0x7B, 0xA0, 0xAE, 0x2C, 0xDE, 0x01, 0xC8, 0xD4];
        ca.key_identifier_method = KeyIdMethod::PreSpecified(id.to_vec());
        let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
        let mut leaf = CertificateParams::new(vec!["a.example.com".to_string()]).unwrap();
        leaf.use_authority_key_identifier_extension = true;
        leaf.serial_number = Some(SerialNumber::from(vec![0x00, 0x87, 0x65, 0x43, 0x21]));
        leaf.signed_by(&KeyPair::generate().unwrap(), &ca).unwrap().pem()
    }

    #[test]
    fn the_id_of_a_certificate_is_that_of_the_rfc() {
        assert_eq!(certificate_id(example().as_bytes()).as_deref(), Some("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"));
        let own = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
        assert_eq!(certificate_id(own.cert.pem().as_bytes()), None, "it does not say who has signed it");
        assert_eq!(certificate_id(b""), None);
    }

    #[test]
    fn times_are_read_in_every_form_of_rfc_3339() {
        const AT: i64 = 1_735_790_400; // 2025-01-02T04:00:00Z
        for good in ["2025-01-02T04:00:00Z", "2025-01-02t04:00:00z", "2025-01-02T04:00:00.123456789Z", "2025-01-02T06:30:00+02:30", "2025-01-01T23:00:00-05:00"] {
            assert_eq!(parse_time(good), Some(AT), "{good}");
        }
        for bad in ["", "2025-01-02", "2025-01-02T04:00:00", "2025-13-02T04:00:00Z", "2025-02-30T04:00:00Z", "2025-01-02T04:00:00.Z", "2025-01-02T04:00:00+2:30", "2025-01-02T04:00:00Zx", "+025-01-02T04:00:00Z", "2025-01-02T04:00:0éZ", "2025-01-02T04:00:00é", "2025-01-02T25:00:00Z"] {
            assert_eq!(parse_time(bad), None, "{bad}");
        }
    }

    #[test]
    fn an_answer_that_names_no_time_is_none() {
        let window = |start: &str, end: &str| format!(r#"{{"suggestedWindow": {{"start": "{start}", "end": "{end}"}}, "explanationURL": "https://ca.test/why"}}"#);
        let good = window("2025-01-02T04:00:00Z", "2025-01-03T04:00:00Z");
        let w = read_window(good.as_bytes(), Some("21600")).unwrap();
        assert_eq!((w.end - w.start, w.ask_again, w.explanation.as_deref()), (86_400, Duration::from_secs(21_600), Some("https://ca.test/why")));
        for _ in 0..100 {
            assert!((w.start..w.end).contains(&w.pick()));
        }
        for (said, taken) in [(None, 21_600), (Some("0"), 60), (Some("999999999"), 86_400), (Some("soon"), 21_600)] {
            assert_eq!(read_window(good.as_bytes(), said).unwrap().ask_again.as_secs(), taken, "{said:?}");
        }
        let (a, b) = ("2025-01-02T04:00:00Z", "2025-01-03T04:00:00Z");
        for bad in [String::new(), "[]".into(), "{}".into(), window(b, a), window(a, a), window(a, "never"), r#"{"suggestedWindow": 5}"#.into()] {
            assert!(read_window(bad.as_bytes(), None).is_err(), "{bad}");
        }
    }
}
