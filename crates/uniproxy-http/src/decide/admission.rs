//! Checks that come before any rule: which site a request is for, and whether it may be
//! served at all.

use std::sync::OnceLock;
use std::time::Duration;

use uniproxy_h1::{BodyKind, Method, Request, check_host};
use uniproxy_route::{SiteId, is_suspicious_path};
use uniproxy_rt as rt;
use uniproxy_stick::StickKey;

use super::{Deciding, Target, error, header};
use crate::client_conn::{ClientConn, Speaks};
use crate::frontend::FrontId;
use crate::head::own_response;
use crate::reply::{Halt, plain};
use crate::service::Worker;

/// The site of a request. ACME challenges are answered here: they come over plain HTTP, for
/// any host, before routing and limits (RFC 8555 8.3), and only to `listen.http`.
pub(super) fn site(w: &Worker, conn: &ClientConn, req: &Request<'_, '_>, target: &Target<'_>, close: bool) -> Result<SiteId, Halt> {
    if conn.front == FrontId::HTTP
        && let Some(store) = &w.svc.acme
        && let Some(token) = target.path().strip_prefix(b"/.well-known/acme-challenge/")
    {
        let answer = std::str::from_utf8(token).ok().and_then(|t| store.get(t));
        return Err(match answer {
            Some(key_auth) => Halt::reply(plain(&key_auth, close), close),
            None => error(w, 404),
        });
    }
    // The rules that normalize the target get to fix it first: the route check after them refuses
    // what is left.
    let found = w.svc.router.site_in(conn.front.scope(), target.host);
    if is_suspicious_path(target.path()) && !found.is_some_and(|s| w.svc.site_ext[s.index()].normalizes_uri) {
        return Err(error(w, 400));
    }
    // Absolute-form: RFC 9112 says to use the target's authority and ignore Host, but an invalid
    // authority or a Host that disagrees is a classic way to make two components route differently;
    // reject it like HAProxy does.
    if let Some(a) = target.authority {
        if check_host(a).is_err() {
            return Err(error(w, 400));
        }
        if let Some(h) = header(req.headers, b"host")
            && !h.eq_ignore_ascii_case(a)
        {
            return Err(error(w, 400));
        }
    }
    found.ok_or_else(|| error(w, 404))
}

/// Everything a site checks before its rules. `count`: this is the request's first round, so
/// it uses up the client's rate limit.
pub(super) fn admit(d: &Deciding<'_>, count: bool) -> Result<(), Halt> {
    // RFC 9110 11.6.2 and 11.7.2 define both as single fields; two values let the proxy and a
    // backend disagree on which credentials apply.
    if count && d.seen.credentials.iter().any(|fields| *fields > 1) {
        return Err(d.error(None, 400));
    }
    body_size(d)?;
    // Before the rate limit, so that redirects do not consume a client's budget.
    https_redirect(d)?;
    if count {
        rate_limit(d)?;
    }
    tls_identity(d)?;
    super::crt_identity::crt_identity(d)
}

/// `max_body` for a declared length, as far as it is the same whatever route the request will have; the rest
/// is counted while the body streams.
fn body_size(d: &Deciding<'_>) -> Result<(), Halt> {
    match d.body {
        BodyKind::Length(n) if d.w.svc.body_most.most(d.site.index(), None).is_some_and(|max| n > max) => Err(d.error(None, 413)),
        _ => Ok(()),
    }
}

/// Plain HTTP for a site that has HTTPS: send it there (Caddy's default).
fn https_redirect(d: &Deciding<'_>) -> Result<(), Halt> {
    let svc = &d.w.svc;
    let Some(port) = svc.https_port else { return Ok(()) };
    if d.conn.https()
        || !svc.https_sites.get(d.site.index()).copied().unwrap_or(false)
        || svc.router.site_config(d.site).http != uniproxy_config::model::HttpMode::Redirect
    {
        return Ok(());
    }
    if d.parts.req.method == Method::Connect {
        return Err(d.error(None, 501)); // as over HTTPS: there is no page to go to
    }
    let host = host_without_port(d.target.host);
    // Without a valid host the Location could point to another host.
    if host.is_empty() || check_host(d.target.host).is_err() {
        return Err(d.error(None, 400));
    }
    let mut location = format!("https://{}", String::from_utf8_lossy(host));
    if port != 443 {
        location.push_str(&format!(":{port}"));
    }
    // (`OPTIONS *` is about the server itself, which is an address without a path: RFC 9112 3.2.4.)
    if d.target.origin.starts_with(b"/") {
        location.push_str(&String::from_utf8_lossy(&d.target.origin));
    }
    Err(d.answer(None, own_response(308, &[("location", &location)], d.close), d.close))
}

/// Header values up to this length are stored directly; longer values are keyed-hashed so the
/// rate-limit table stays bounded in memory regardless of header size.
const MAX_RAW_RATE_KEY: usize = 64;

fn rate_key_hmac() -> &'static ring::hmac::Key {
    static KEY: OnceLock<ring::hmac::Key> = OnceLock::new();
    KEY.get_or_init(|| {
        let mut secret = [0u8; 32];
        let _ = getrandom::fill(&mut secret);
        ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &secret)
    })
}

fn header_stick_key(value: &[u8]) -> StickKey {
    if value.len() <= MAX_RAW_RATE_KEY {
        return StickKey::Bytes(value.into());
    }
    let tag = ring::hmac::sign(rate_key_hmac(), value);
    StickKey::Bytes(tag.as_ref().into())
}

fn rate_limit(d: &Deciding<'_>) -> Result<(), Halt> {
    use uniproxy_config::model::RateKey;
    use uniproxy_stick::Decision;
    let svc = &d.w.svc;
    let Some(lim) = &svc.rate_limits[d.site.index()] else { return Ok(()) };
    let now_ms = rt::now().saturating_duration_since(svc.epoch).as_millis() as u64;
    let deny_after = match &lim.key {
        RateKey::Ip => d.conn.peer.ip().and_then(|ip| match lim.limiter.check(&StickKey::Ip(ip), now_ms) {
            Decision::Deny { retry_after } => Some(retry_after),
            Decision::Allow => None,
        }),
        // Every value of a repeated header counts, so a client cannot hide an API key behind a
        // fresh dummy header. Without the header the client is counted by its address.
        RateKey::Header(name) => {
            let mut any = false;
            let mut deny: Option<Duration> = None;
            let name = name.as_bytes();
            for (i, h) in d.parts.req.headers.iter().enumerate() {
                if !h.name.eq_ignore_ascii_case(name) {
                    continue;
                }
                any = true;
                if d.parts.req.headers[..i].iter().any(|p| p.name.eq_ignore_ascii_case(name) && p.value == h.value) {
                    continue;
                }
                if let Decision::Deny { retry_after } = lim.limiter.check(&header_stick_key(h.value), now_ms) {
                    deny = Some(deny.map_or(retry_after, |prev| prev.max(retry_after)));
                }
            }
            if any {
                deny
            } else {
                d.conn.peer.ip().and_then(|ip| match lim.limiter.check(&StickKey::Ip(ip), now_ms) {
                    Decision::Deny { retry_after } => Some(retry_after),
                    Decision::Allow => None,
                })
            }
        }
    };
    let Some(retry_after) = deny_after else { return Ok(()) };
    let secs = retry_after.as_secs() + u64::from(retry_after.subsec_nanos() > 0);
    let page = svc.errors.generated(Some(d.site.index()), 429, &[("retry-after", &secs.max(1).to_string())], d.close);
    Err(d.answer(None, page, d.close))
}

/// The certificate was chosen for the SNI name: the request must be for the same site (RFC
/// 9110 7.4 allows 421 here; the alternative is domain fronting). And a site that requires a
/// client certificate is never served on a connection without one. One that was shown to another
/// site says nothing here, because that site may trust other CAs. Over HTTP/3 clients are not
/// asked for certificates: a site that does so sends them to another version of HTTP.
fn tls_identity(d: &Deciding<'_>) -> Result<(), Halt> {
    let svc = &d.w.svc;
    let Some(tls) = &d.conn.tls else {
        return if svc.client_auth[d.site.index()] == Some(true) { Err(d.error(None, 421)) } else { Ok(()) };
    };
    // The site that the handshake was with: without a name it is `*`, if there is one.
    let here = svc.router.site_in(d.conn.front.scope(), tls.sni.as_ref().map_or(b"", |s| s.as_bytes())) == Some(d.site);
    let no_certificate = match svc.client_auth[d.site.index()] {
        Some(_) if d.conn.speaks == Speaks::Http3 => true,
        Some(_) if tls.cert.is_some() => !here,
        Some(required) => required,
        None => false,
    };
    if (tls.sni.is_some() && !here) || no_certificate { Err(d.error(None, 421)) } else { Ok(()) }
}

/// `example.com:8080` → `example.com`; `[::1]:80` → `[::1]`.
pub(crate) fn host_without_port(host: &[u8]) -> &[u8] {
    if host.first() == Some(&b'[') {
        return host.iter().position(|&b| b == b']').map_or(host, |i| &host[..=i]);
    }
    host.iter().rposition(|&b| b == b':').map_or(host, |i| &host[..i])
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn long_header_rate_keys_stay_bounded_and_distinct() {
        let mut seen = HashSet::new();
        for i in 0..1000u32 {
            let mut val = vec![b'a'; 8192];
            val[..4].copy_from_slice(&i.to_be_bytes());
            let key = header_stick_key(&val);
            assert_eq!(key, header_stick_key(&val), "key must be deterministic");
            let StickKey::Bytes(bytes) = key else { panic!("expected bytes key") };
            assert!(bytes.len() <= MAX_RAW_RATE_KEY, "key length {} exceeds bound", bytes.len());
            assert!(seen.insert(bytes), "distinct values collided");
        }
        let StickKey::Bytes(short) = header_stick_key(b"api-key-1") else { panic!("expected bytes key") };
        assert_eq!(&*short, b"api-key-1");
    }
}
