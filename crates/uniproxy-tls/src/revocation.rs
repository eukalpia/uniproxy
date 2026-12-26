//! `do-ocsp-request`: whether the certificate that a client has shown is revoked. The responder is the
//! one that the certificate names, and its answer is checked as a stapled one is.
//!
//! Nobody is asked before the certificate has an issuer that is known and has really signed it: else
//! a client could name any address, and have this process send requests there. An answer is kept
//! while it is current (for `max_delay` at most), a failure for a moment, and who asks about the same
//! certificate meanwhile waits for the same answer.

use std::hash::{Hash, Hasher};
use std::io;
use std::sync::Arc;
use std::time::Duration;

use uniproxy_rt::{Bounds, Desk};

use crate::ocsp::{self, Refusal, Word};
use crate::ocsp_der as der;
use crate::ocsp_http::{self, Failure, Url};
use crate::ocsp_update::OcspPolicy;

/// Certificates that are asked about at once, and answers that are kept.
const BOUNDS: Bounds = Bounds { at_once: 64, kept: 1024 };
/// How long nobody is asked again after a failure.
const AFTER_FAILURE: Duration = Duration::from_secs(5);
/// A chain with more issuers one above the other than this is not followed. (The handshake takes fewer.)
const MOST_IN_CHAIN: usize = 10;

/// What the `status-var` of `do-ocsp-request` says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    Good,
    Revoked,
    /// The responder does not know the certificate, or there is no answer that could be believed.
    Unknown,
    /// There is no certificate, or it names no responder.
    Inapplicable,
}

impl Standing {
    pub fn name(self) -> &'static str {
        match self {
            Standing::Good => "good",
            Standing::Revoked => "revoked",
            Standing::Unknown => "unknown",
            Standing::Inapplicable => "inapplicable",
        }
    }
}

/// The outcome: the standing, and the code of what went wrong (`ocsp_check_err_str` has the texts; 0:
/// nothing).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checked {
    pub standing: Standing,
    pub reason: u8,
}

impl Checked {
    /// There was nobody to ask.
    pub const UNASKED: Checked = Checked::unknown(NO_ANSWER);
    pub const INAPPLICABLE: Checked = Checked { standing: Standing::Inapplicable, reason: 0 };

    const fn unknown(reason: u8) -> Checked {
        Checked { standing: Standing::Unknown, reason }
    }
}

// The codes of configuration.txt, `do-ocsp-request`.
const UNKNOWN_CERT: u8 = 2;
const INVALID: u8 = 3;
const SIGNATURE: u8 = 4;
const NOT_YET_VALID: u8 = 5;
const EXPIRED: u8 = 6;
const NO_ANSWER: u8 = 7;
const NO_ISSUER: u8 = 8;
const OTHER_CERT: u8 = 9;
const TIMEOUT: u8 = 11;

fn code_of(why: Refusal) -> u8 {
    match why {
        Refusal::Malformed | Refusal::Responses | Refusal::NoNextUpdate => INVALID,
        Refusal::Status(_) | Refusal::NotBasic | Refusal::NotGood => UNKNOWN_CERT,
        Refusal::WrongCertId => OTHER_CERT,
        Refusal::NotYetValid => NOT_YET_VALID,
        Refusal::Expired => EXPIRED,
        Refusal::Responder | Refusal::Signature => SIGNATURE,
        Refusal::NoIssuer => NO_ISSUER,
    }
}

/// Asks about the certificates of clients, on a thread of its own.
pub struct Revocations {
    desk: Desk<Shown, Checked>,
}

/// What a client has shown: its certificate, which has been verified, and all that it has sent, one
/// certificate after the other. All of it is DER.
#[derive(Clone)]
struct Shown {
    leaf: Vec<u8>,
    chain: Vec<u8>,
}

// The question is about the certificate: whatever is sent with it, its issuer is the same, and so is the answer.
impl PartialEq for Shown {
    fn eq(&self, other: &Shown) -> bool {
        self.leaf == other.leaf
    }
}

impl Eq for Shown {}

impl Hash for Shown {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.leaf.hash(state);
    }
}

/// A certificate that may be asked about.
struct Question<'a> {
    leaf: &'a [u8],
    issuer: Vec<u8>,
    url: Url,
}

impl Revocations {
    /// `issuers` gives the certificates (DER) that may have issued those of clients, as they are now.
    /// `policy` gives the timeout, the proxy, and how long an answer is used.
    pub fn start(policy: OcspPolicy, issuers: impl Fn() -> Vec<Vec<u8>> + Send + 'static) -> io::Result<Revocations> {
        let proxy = policy.proxy.as_deref().map(ocsp_http::parse_http_url).transpose();
        let proxy = Arc::new(proxy.map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, ocsp_http::text_of(&e)))?);
        let longest = Duration::from_secs(u64::try_from(policy.max_delay).unwrap_or(0));
        let timeout = policy.timeout;
        let desk = Desk::open("uniproxy-ocsp", BOUNDS, move |shown: Shown| {
            let (proxy, question) = (proxy.clone(), question(&shown, &issuers));
            async move {
                let (issuer, url) = match question {
                    Ok(known) => known,
                    Err(checked) => return (checked, AFTER_FAILURE),
                };
                let q = Question { leaf: &shown.leaf, issuer, url };
                let (checked, good_for) = ask(&q, Option::as_ref(&proxy), timeout).await;
                (checked, good_for.min(longest).max(AFTER_FAILURE))
            }
        })?;
        Ok(Revocations { desk })
    }

    /// The standing of `leaf`, which has been verified. `chain`: what the client has sent, one DER
    /// certificate after the other.
    pub async fn of(&self, leaf: &[u8], chain: Option<&[u8]>) -> Checked {
        let shown = Shown { leaf: leaf.to_vec(), chain: chain.unwrap_or_default().to_vec() };
        self.desk.ask(shown).await.unwrap_or(Checked::UNASKED)
    }
}

/// True when `parent` (DER certificate) is the issuer of `child` and its signature verifies.
pub(crate) fn signed_by(child: &der::Cert<'_>, parent: &[u8]) -> bool {
    der::cert(parent).is_some_and(|p| p.subject == child.issuer)
        && ocsp::verify(parent, child.sig_alg, child.tbs, child.sig)
}

/// The certificate that has issued `cert`: one of `trusted`, or one of those that the client has sent, wherever it
/// stands among them, if a trusted one is above it. The search goes from the trusted ones down, so what they have not
/// signed is looked at once, however much of it there is.
fn issuer_of(cert: &der::Cert<'_>, sent: &[u8], trusted: &[Vec<u8>]) -> Option<Vec<u8>> {
    if let Some(found) = trusted.iter().find(|c| signed_by(cert, c)) {
        return Some(found.clone());
    }
    let elements = der::elements(sent).unwrap_or_default();
    let mut left: Vec<(&[u8], der::Cert<'_>)> = Vec::new();
    for raw in elements.iter().skip(1).map(|c| c.raw) {
        if let Some(cert) = der::cert(raw).filter(|_| left.iter().all(|(other, _)| *other != raw)) {
            left.push((raw, cert));
        }
    }
    // (Name and certificate. Most are told apart by their names.)
    let mut known: Vec<(&[u8], &[u8])> = trusted.iter().filter_map(|c| Some((der::cert(c)?.subject, c.as_slice()))).collect();
    for _ in 0..MOST_IN_CHAIN {
        let is_known = |c: &der::Cert<'_>| known.iter().any(|(name, k)| *name == c.issuer && signed_by(c, k));
        let (signed, others) = left.into_iter().partition::<Vec<_>, _>(|(_, c)| is_known(c));
        if let Some((found, _)) = signed.iter().find(|(raw, _)| signed_by(cert, raw)) {
            return Some(found.to_vec());
        }
        if signed.is_empty() {
            return None;
        }
        known = signed.into_iter().map(|(raw, c)| (c.subject, raw)).collect();
        left = others;
    }
    None
}

/// The issuer of what is shown and the address of its responder, or what is to be said without asking.
fn question(shown: &Shown, issuers: &impl Fn() -> Vec<Vec<u8>>) -> Result<(Vec<u8>, Url), Checked> {
    let cert = der::cert(&shown.leaf).ok_or(Checked::unknown(INVALID))?;
    let url = der::aia_ocsp_uri(&cert).ok_or(Checked::INAPPLICABLE)?;
    let issuer = issuer_of(&cert, &shown.chain, &issuers()).ok_or(Checked::unknown(NO_ISSUER))?;
    Ok((issuer, ocsp_http::parse_http_url(&url).map_err(|_| Checked::unknown(NO_ANSWER))?))
}

/// One question to a responder: the answer, and for how long it is good.
async fn ask(q: &Question<'_>, proxy: Option<&Url>, timeout: Duration) -> (Checked, Duration) {
    let failed = |reason| (Checked::unknown(reason), Duration::ZERO);
    let Some(request) = der::request(q.leaf, &q.issuer) else { return failed(INVALID) };
    let answer = match ocsp_http::post(&q.url, proxy, &request, timeout).await {
        Ok(answer) => answer,
        Err(Failure::Timeout) => return failed(TIMEOUT),
        Err(_) => return failed(NO_ANSWER),
    };
    let now = crate::cert::now_secs();
    let word = match ocsp::word(&answer, q.leaf, &q.issuer, now) {
        Ok(word) => word,
        Err(why) => return failed(code_of(why)),
    };
    let current = word.current(now);
    let good_for = current.map_or(0, |c| c.expires().saturating_sub(now));
    let reason = current.map_or_else(code_of, |_| 0);
    let standing = match word.status {
        // A revocation does not go out of date.
        Word::REVOKED => Standing::Revoked,
        Word::GOOD if current.is_ok() => Standing::Good,
        Word::GOOD => return failed(reason),
        _ => return failed(UNKNOWN_CERT),
    };
    (Checked { standing, reason }, Duration::from_secs(u64::try_from(good_for).unwrap_or(0)))
}

#[cfg(test)]
mod tests;
