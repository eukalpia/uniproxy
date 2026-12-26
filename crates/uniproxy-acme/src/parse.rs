//! Parsing of the CA's objects (order, authorization, challenge, problem documents) and the
//! checks on what we send and receive: names, `Retry-After`, backoff, the issued chain.

use std::net::IpAddr;
use std::time::Duration;

use serde_json::Value;
use x509_parser::extensions::GeneralName;

use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;

use crate::error::{Error, Problem};
use crate::http::Response;

/// Longest `Retry-After` we are willing to sleep for.
const MAX_RETRY_AFTER_SECS: u64 = 300;
/// Most authorizations accepted in one ACME order (orders hold at most 100 names).
const MAX_AUTHORIZATIONS: usize = 200;
/// Most challenges accepted in one authorization.
const MAX_CHALLENGES: usize = 32;
/// Most certificates accepted in an issued PEM chain.
const MAX_CHAIN_CERTS: usize = 16;

pub(crate) struct Order {
    pub(crate) status: String,
    pub(crate) authorizations: Vec<String>,
    pub(crate) finalize: String,
    pub(crate) certificate: Option<String>,
}

pub(crate) struct Authz {
    pub(crate) identifier: String,
    /// The authorization is for `*.<identifier>`.
    pub(crate) wildcard: bool,
    pub(crate) status: String,
    pub(crate) challenges: Vec<Challenge>,
}

pub(crate) struct Challenge {
    pub(crate) kind: String,
    pub(crate) url: String,
    pub(crate) token: String,
    pub(crate) status: String,
    pub(crate) error: Option<Problem>,
}

pub(crate) fn parse_order(v: &Value) -> Result<Order, Error> {
    let raw = v
        .get("authorizations")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::Protocol("order has no authorizations".into()))?;
    if raw.len() > MAX_AUTHORIZATIONS {
        return Err(Error::Protocol(format!("order has more than {MAX_AUTHORIZATIONS} authorizations")));
    }
    let authorizations = raw
        .iter()
        .map(|a| a.as_str().map(str::to_string).ok_or_else(|| Error::Protocol("authorization is not a URL".into())))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Order {
        status: str_field(v, "status")?.to_string(),
        authorizations,
        finalize: str_field(v, "finalize")?.to_string(),
        certificate: v.get("certificate").and_then(Value::as_str).map(str::to_string),
    })
}

pub(crate) fn parse_authz(v: &Value) -> Result<Authz, Error> {
    let ident = v.get("identifier");
    let value = ident
        .and_then(|i| i.get("value"))
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Protocol("authorization has no identifier value".into()))?;
    // A name that looks like an address is no address, and the other way round.
    let identifier = match (ident.and_then(|i| i.get("type")).and_then(Value::as_str), ip_of(value)) {
        (Some("dns"), None) => value.to_ascii_lowercase(),
        (Some("ip"), Some(ip)) => ip.to_string(),
        _ => return Err(Error::Protocol("authorization is not for a dns or ip identifier".into())),
    };
    let raw_challenges = v
        .get("challenges")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::Protocol("authorization has no challenges".into()))?;
    if raw_challenges.len() > MAX_CHALLENGES {
        return Err(Error::Protocol(format!("authorization has more than {MAX_CHALLENGES} challenges")));
    }
    let challenges = raw_challenges
        .iter()
        .map(|c| {
            Ok(Challenge {
                kind: str_field(c, "type")?.to_string(),
                url: str_field(c, "url")?.to_string(),
                token: str_field(c, "token").unwrap_or_default().to_string(),
                status: str_field(c, "status").unwrap_or_default().to_string(),
                error: c.get("error").and_then(|e| problem_from(e, 0)),
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let wildcard = v.get("wildcard").and_then(Value::as_bool).unwrap_or(false);
    Ok(Authz { identifier, wildcard, status: str_field(v, "status")?.to_string(), challenges })
}

/// The name we asked for that the CA's authorization is about, if there is one. That of a wildcard says so
/// (RFC 8555 section 7.1.4) and is for `*.<identifier>` alone. Some CAs do not say it: when only the wildcard was
/// asked for, it can be nothing else.
pub(crate) fn requested_name(names: &[String], authz: &Authz) -> Option<String> {
    let (name, wildcard) = (&authz.identifier, format!("*.{}", authz.identifier));
    if !authz.wildcard && names.contains(name) {
        return Some(name.clone());
    }
    names.contains(&wildcard).then_some(wildcard)
}

pub(crate) fn challenge_failure(authz: &Authz) -> String {
    let detail = authz
        .challenges
        .iter()
        .find_map(|c| c.error.as_ref().map(|e| format!("{} {}: {e}", c.kind, c.status)))
        .unwrap_or_else(|| "no error detail".into());
    format!("authorization for {} is {}: {detail}", authz.identifier, authz.status)
}

/// The IP address that a name of a certificate is, if it is one.
pub(crate) fn ip_of(name: &str) -> Option<IpAddr> {
    name.parse().ok()
}

/// Checks the DNS names and IP addresses of an order and returns the lowercased list. `wildcards`: they are proved
/// by DNS-01, which does for wildcards, and not for addresses (RFC 8738, 7).
pub(crate) fn validate_names(names: &[&str], wildcards: bool) -> Result<Vec<String>, Error> {
    if names.is_empty() {
        return Err(Error::Config("no names to issue for".into()));
    }
    if names.len() > 100 {
        return Err(Error::Config("more than 100 names in one order".into()));
    }
    let mut out: Vec<String> = Vec::with_capacity(names.len());
    for raw in names {
        let name = match ip_of(raw) {
            Some(_) if wildcards => return Err(Error::Config(format!("{raw}: an IP address cannot be proved by DNS-01"))),
            Some(ip) => ip.to_string(),
            None => raw.to_ascii_lowercase(),
        };
        if ip_of(&name).is_none() {
            check_dns_name(&name, wildcards)?;
        }
        if out.contains(&name) {
            return Err(Error::Config(format!("name {name:?} is listed twice")));
        }
        out.push(name);
    }
    Ok(out)
}

/// Whether `name` is a DNS name in lower case that a CA may be asked about; `wildcards`: also `*.` before one.
///
/// # Errors
///
/// [`Error::Config`], which says what is wrong with it.
pub fn check_dns_name(name: &str, wildcards: bool) -> Result<(), Error> {
    let bad = |why: &str| Error::Config(format!("name {name:?}: {why}"));
    if name.len() > 253 {
        return Err(bad("longer than 253 bytes"));
    }
    // A wildcard is `*.` before a name, and only DNS-01 proves it.
    let name = match name.strip_prefix("*.") {
        Some(rest) if wildcards => rest,
        _ if name.contains('*') => return Err(bad(if wildcards { "a wildcard is only `*.` before a name" } else { "wildcards need DNS-01 (challenge dns-01)" })),
        _ => name,
    };
    if !name.contains('.') {
        return Err(bad("needs at least one dot"));
    }
    for label in name.split('.') {
        let ok = !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !ok {
            return Err(bad("not a valid DNS label"));
        }
    }
    if name.rsplit('.').next().is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit())) {
        return Err(bad("looks like an IP address, and is none"));
    }
    Ok(())
}

/// Seconds from a `Retry-After` value. HTTP-date values are not parsed and give `None`.
pub(crate) fn retry_after_secs(value: &str) -> Option<u64> {
    let v = value.trim();
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse().ok()
}

/// How long to wait between two polls of an order: the server's `Retry-After` when it gives one,
/// else `delay`. Never less than a second: a `Retry-After: 0` would make a tight loop of requests.
pub(crate) fn poll_wait(retry_after: Option<&str>, delay: Duration) -> Duration {
    retry_after.and_then(retry_after_secs).map_or(delay, |secs| Duration::from_secs(secs.max(1)))
}

/// How long to wait before retry number `attempt` (from 0). `None` means give up: the server
/// asked for longer than [`MAX_RETRY_AFTER_SECS`].
///
/// A `Retry-After` is honored, but at least one second, so a zero is not a tight loop.
/// Without one, the wait doubles from 1 second and is capped at 60.
pub(crate) fn backoff(attempt: u32, retry_after: Option<&str>) -> Option<Duration> {
    match retry_after.and_then(retry_after_secs) {
        Some(secs) if secs > MAX_RETRY_AFTER_SECS => None,
        Some(secs) => Some(Duration::from_secs(secs.max(1))),
        None => Some(Duration::from_secs((1u64 << attempt.min(6)).min(60))),
    }
}

/// An IP address as a certificate has it.
fn ip_from(bytes: &[u8]) -> Option<IpAddr> {
    let v4 = || <[u8; 4]>::try_from(bytes).ok().map(IpAddr::from);
    v4().or_else(|| <[u8; 16]>::try_from(bytes).ok().map(IpAddr::from))
}

pub(crate) fn parse_json(body: &[u8]) -> Result<Value, Error> {
    serde_json::from_slice(body).map_err(|e| Error::Protocol(format!("JSON: {e}")))
}

pub(crate) fn str_field<'a>(v: &'a Value, key: &str) -> Result<&'a str, Error> {
    v.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Protocol(format!("missing string field {key:?}")))
}

pub(crate) fn problem_from(v: &Value, status: u16) -> Option<Problem> {
    let kind = v.get("type")?.as_str()?.to_string();
    let detail = v.get("detail").and_then(Value::as_str).unwrap_or("").to_string();
    Some(Problem { kind, detail, status })
}

/// The RFC 7807 problem in a response body, if there is one.
pub(crate) fn parse_problem(status: u16, body: &[u8]) -> Option<Problem> {
    let v: Value = serde_json::from_slice(body).ok()?;
    problem_from(&v, status)
}

pub(crate) fn status_error(resp: &Response) -> Error {
    match parse_problem(resp.status, &resp.body) {
        Some(p) => Error::Problem(p),
        None => Error::Status {
            status: resp.status,
            body: String::from_utf8_lossy(&resp.body[..resp.body.len().min(512)]).into_owned(),
        },
    }
}

/// Checks every certificate in the chain: valid PEM/X.509, bounded length, none expired, and the
/// leaf covers every requested name and matches our generated key.
pub(crate) fn check_chain(chain: &[u8], names: &[String], public_point: &[u8]) -> Result<(), Error> {
    let now = x509_parser::time::ASN1Time::now();
    let mut count = 0usize;
    for item in CertificateDer::pem_slice_iter(chain) {
        count += 1;
        if count > MAX_CHAIN_CERTS {
            return Err(Error::Crypto(format!("CA returned more than {MAX_CHAIN_CERTS} certificates")));
        }
        let der = item.map_err(|e| Error::Crypto(format!("CA returned bad PEM: {e}")))?;
        let (_, cert) = x509_parser::parse_x509_certificate(&der)
            .map_err(|e| Error::Crypto(format!("CA returned a bad certificate: {e}")))?;
        // (Not when it begins: the clock here may be behind.)
        if cert.validity().not_after < now {
            let msg = if count == 1 {
                "the issued certificate has expired already"
            } else {
                "an intermediate certificate in the chain has expired"
            };
            return Err(Error::Crypto(msg.into()));
        }
        if count == 1 {
            let sans: Vec<String> = match cert.subject_alternative_name() {
                Ok(Some(ext)) => ext
                    .value
                    .general_names
                    .iter()
                    .filter_map(|g| match g {
                        GeneralName::DNSName(d) => Some(d.to_ascii_lowercase()),
                        GeneralName::IPAddress(bytes) => ip_from(bytes).map(|ip| ip.to_string()),
                        _ => None,
                    })
                    .collect(),
                _ => Vec::new(),
            };
            for name in names {
                if !sans.contains(name) {
                    return Err(Error::Crypto(format!("issued certificate does not cover {name}")));
                }
            }
            if cert.public_key().subject_public_key.data.as_ref() != public_point {
                return Err(Error::Crypto("issued certificate does not match the key we generated".into()));
            }
        }
    }
    if count == 0 {
        return Err(Error::Crypto("CA returned no certificate".into()));
    }
    Ok(())
}
