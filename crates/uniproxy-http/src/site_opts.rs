//! Per-site HTTP options and request identity: the compiled form of `options`,
//! `unique_id` and `captures` (configuration.txt 4.2 and 4.3).
//!
//! Everything here runs per request on the event loop, so it does no allocation beyond what the
//! request's own bytes need, and every bound comes from the configuration (capture length and
//! count are bounded at load time).

use uniproxy_config::model::{CaptureSpec, Captures, RestrictHdrNames, SiteOptions};
use uniproxy_h1::Header;
use uniproxy_rules::LogFmt;
use uniproxy_rules::logfmt::RuleInfo;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx;

/// The compiled `unique_id`: the format and the header that carries the id to the server.
pub(crate) struct UniqueIdRt {
    pub fmt: LogFmt,
    pub header: Option<String>,
}

/// The per-site extras the request path reads.
pub(crate) struct SiteExt {
    pub options: SiteOptions,
    pub unique_id: Option<UniqueIdRt>,
    pub captures: Captures,
}

/// `http-restrict-req-hdr-names`: may a request header name be forwarded? Only the characters
/// `[A-Za-z0-9-]` (configuration.txt, `option http-restrict-req-hdr-names`).
pub fn restricted_name_ok(name: &[u8]) -> bool {
    !name.is_empty() && name.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

/// What `http-restrict-req-hdr-names` does with a request's headers.
#[derive(Debug, PartialEq, Eq)]
pub enum Restricted {
    /// Every name passes, or the policy is `preserve`.
    Pass,
    /// Forward only the headers whose names pass (`delete`).
    Keep(Vec<usize>),
    /// Answer 403 (`reject`).
    Reject,
}

/// Applies the restriction policy to the request headers as the rules left them.
pub fn restrict(policy: RestrictHdrNames, headers: &[Header<'_>]) -> Restricted {
    if policy == RestrictHdrNames::Preserve || headers.iter().all(|h| restricted_name_ok(h.name)) {
        return Restricted::Pass;
    }
    match policy {
        RestrictHdrNames::Reject => Restricted::Reject,
        RestrictHdrNames::Delete => {
            Restricted::Keep(headers.iter().enumerate().filter(|(_, h)| restricted_name_ok(h.name)).map(|(i, _)| i).collect())
        }
        RestrictHdrNames::Preserve => Restricted::Pass,
    }
}

/// The value of a captured header: the first occurrence, cut to `spec.len` bytes.
pub fn capture_value(headers: &[Header<'_>], spec: &CaptureSpec) -> Option<Vec<u8>> {
    let name = spec.header.as_deref()?;
    let h = headers.iter().find(|h| h.name.eq_ignore_ascii_case(name.as_bytes()))?;
    Some(h.value[..h.value.len().min(spec.len)].to_vec())
}

/// The values of the header captures among `specs` (declared slots are not logged), in order.
pub fn header_captures(headers: &[Header<'_>], specs: &[CaptureSpec]) -> Vec<Option<Vec<u8>>> {
    specs.iter().filter(|s| s.header.is_some()).map(|s| capture_value(headers, s)).collect()
}

/// The captures of every configured request (or response) header, in configuration order.
pub fn capture_all(headers: &[Header<'_>], specs: &[CaptureSpec]) -> Vec<Option<Vec<u8>>> {
    specs.iter().map(|s| capture_value(headers, s)).collect()
}

/// The id of a request: the `unique_id` format rendered against the request as it is
/// when the rules start.
pub(crate) fn render_unique_id(u: &UniqueIdRt, ctx: &dyn Ctx) -> Vec<u8> {
    let mut out = Vec::new();
    let mut scratch = Scratch::default();
    u.fmt.render(ctx, &RuleInfo(ctx), &mut scratch, &mut out);
    out
}

/// Extra request headers for the server, from the site options: `Connection: close` for the
/// connection modes that close the server side, and `X-Original-To` for `option originalto`.
pub fn server_headers(opts: &SiteOptions, local: Option<std::net::SocketAddr>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if opts.connection != uniproxy_config::model::ConnMode::KeepAlive {
        out.push(("connection".to_string(), "close".to_string()));
    }
    if opts.originalto
        && let Some(addr) = local
    {
        out.push(("x-original-to".to_string(), addr.to_string()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_restricted_to_alnum_and_hyphen() {
        assert!(restricted_name_ok(b"X-Forwarded-For"));
        assert!(!restricted_name_ok(b"X_Forwarded"));
        assert!(!restricted_name_ok(b""));
        assert!(!restricted_name_ok(b"a b"));
    }
}
