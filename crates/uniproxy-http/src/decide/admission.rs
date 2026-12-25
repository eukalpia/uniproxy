//! Checks that come before any rule: which site a request is for, and whether it may be
//! served at all.

use uniproxy_h1::{BodyKind, Request};
use uniproxy_route::{SiteId, is_suspicious_path};
use uniproxy_rt as rt;

use super::{Deciding, Target, error, header};
use crate::client_conn::{ClientConn, Speaks};
use crate::head::own_response;
use crate::reply::{Halt, plain};
use crate::service::Worker;

/// The site of a request. ACME challenges are answered here: they come over plain HTTP, for
/// any host, before routing and limits (RFC 8555 8.3).
pub(super) fn site(w: &Worker, conn: &ClientConn, req: &Request<'_, '_>, target: &Target<'_>, close: bool) -> Result<SiteId, Halt> {
    if conn.tls.is_none()
        && let Some(store) = &w.svc.acme
        && let Some(token) = target.path.strip_prefix(b"/.well-known/acme-challenge/")
    {
        let answer = std::str::from_utf8(token).ok().and_then(|t| store.get(t));
        return Err(match answer {
            Some(key_auth) => Halt::reply(plain(&key_auth, close), close),
            None => error(w, 404),
        });
    }
    // The rules that normalize the target get to fix it first: the route check after them refuses
    // what is left.
    let found = w.svc.router.site(target.host);
    if is_suspicious_path(target.path) && !found.is_some_and(|s| w.svc.site_ext[s.index()].normalizes_uri) {
        return Err(error(w, 400));
    }
    // Absolute-form: RFC 9112 says to use the target's authority and ignore Host, but a Host
    // that disagrees is a classic way to make two components route differently; reject it like
    // HAProxy does.
    if let Some(a) = target.authority
        && let Some(h) = header(req.headers, b"host")
        && !h.eq_ignore_ascii_case(a)
    {
        return Err(error(w, 400));
    }
    found.ok_or_else(|| error(w, 404))
}

/// Everything a site checks before its rules. `count`: this is the request's first round, so
/// it uses up the client's rate limit.
pub(super) fn admit(d: &Deciding<'_>, count: bool) -> Result<(), Halt> {
    body_size(d)?;
    // Before the rate limit, so that redirects do not consume a client's budget.
    https_redirect(d)?;
    if count {
        rate_limit(d)?;
    }
    tls_identity(d)?;
    super::crt_identity::crt_identity(d)
}

/// `limits.max_body` for a declared length; the rest is counted while the body streams.
fn body_size(d: &Deciding<'_>) -> Result<(), Halt> {
    match (d.body, d.w.svc.opts.max_body) {
        (BodyKind::Length(n), Some(max)) if n > max => Err(d.error(None, 413)),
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
    let host = host_without_port(d.target.host);
    // Without a host the Location would start with `https://` and the path's own `//`: another host.
    if host.is_empty() {
        return Err(d.error(None, 400));
    }
    let mut location = format!("https://{}", String::from_utf8_lossy(host));
    if port != 443 {
        location.push_str(&format!(":{port}"));
    }
    location.push_str(&String::from_utf8_lossy(d.target.origin));
    Err(d.answer(None, own_response(308, &[("location", &location)], d.close), d.close))
}

fn rate_limit(d: &Deciding<'_>) -> Result<(), Halt> {
    use uniproxy_config::model::RateKey;
    use uniproxy_stick::{Decision, StickKey};
    let svc = &d.w.svc;
    let Some(lim) = &svc.rate_limits[d.site.index()] else { return Ok(()) };
    let key = match &lim.key {
        RateKey::Ip => d.conn.peer.ip().map(StickKey::Ip),
        // Without the header a client is known by its address: it must not get around the limit by
        // leaving the header out.
        RateKey::Header(name) => match header(d.parts.req.headers, name.as_bytes()) {
            Some(value) => Some(StickKey::Bytes(value.into())),
            None => d.conn.peer.ip().map(StickKey::Ip),
        },
    };
    let Some(key) = key else { return Ok(()) };
    let now_ms = rt::now().saturating_duration_since(svc.epoch).as_millis() as u64;
    let Decision::Deny { retry_after } = lim.limiter.check(&key, now_ms) else { return Ok(()) };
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
    let here = svc.router.site(tls.sni.as_ref().map_or(b"", |s| s.as_bytes())) == Some(d.site);
    let no_certificate = match svc.client_auth[d.site.index()] {
        Some(_) if d.conn.speaks == Speaks::Http3 => true,
        Some(_) if tls.cert.is_some() => !here,
        Some(required) => required,
        None => false,
    };
    if (tls.sni.is_some() && !here) || no_certificate { Err(d.error(None, 421)) } else { Ok(()) }
}

/// `example.com:8080` → `example.com`; `[::1]:80` → `[::1]`.
pub(super) fn host_without_port(host: &[u8]) -> &[u8] {
    if host.first() == Some(&b'[') {
        return host.iter().position(|&b| b == b']').map_or(host, |i| &host[..=i]);
    }
    host.iter().rposition(|&b| b == b':').map_or(host, |i| &host[..i])
}
