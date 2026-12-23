//! Per-site HTTP options and request identity: the compiled form of `options`,
//! `unique_id` and `captures` (configuration.txt 4.2 and 4.3).
//!
//! Everything here runs per request on the event loop, so it does no allocation beyond what the
//! request's own bytes need, and every bound comes from the configuration (capture length and
//! count are bounded at load time).

use std::net::SocketAddr;
use std::time::Duration;

use uniproxy_addr::Addr;
use uniproxy_config::model::{CaptureSpec, ForwardedParam, RestrictHdrNames, SiteOptions};
use uniproxy_h1::Header;
use uniproxy_rules::LogFmt;
use uniproxy_rules::logfmt::RuleInfo;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx;

use crate::client_conn::ClientConn;

/// The compiled `unique_id`: the format and the header that carries the id to the server.
pub(crate) struct UniqueIdRt {
    pub fmt: LogFmt,
    pub header: Option<String>,
}

/// The per-site extras the request path reads.
pub(crate) struct SiteExt {
    pub options: SiteOptions,
    pub unique_id: Option<UniqueIdRt>,
    /// Of the requests, and of the responses.
    pub captures: [CaptureSlots; 2],
    /// A request rule or ACL of the site looks at the request body.
    pub rules_see_body: bool,
    /// The longest `wait-for-body` of its rules (zero: there is none).
    pub body_wait: Duration,
    /// A request rule of the site normalizes the target (`normalize-uri`). The dot segments and
    /// encodings that are refused at once elsewhere are given to the rules first. What is left
    /// of them is refused when the route is chosen.
    pub normalizes_uri: bool,
}

/// Whether any of the site's request rules or ACLs uses a `req.body` fetch. HAProxy has `option
/// http-buffer-request` for this, and rules that silently never match without it.
pub(crate) fn rules_see_body(site: &uniproxy_config::model::Site) -> bool {
    let acls = site.acls.iter().map(|a| &a.body);
    let routes = site.routes.iter().flat_map(|r| &r.http_request);
    acls.chain(&site.http_request).chain(routes).any(|t| t.text.contains("req.body"))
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

/// The capture slots of the requests (or responses) of a site: those of `captures`, then those
/// that the `capture <sample> len <n>` rules have for themselves.
#[derive(Default)]
pub(crate) struct CaptureSlots {
    pub specs: Vec<CaptureSpec>,
    pub count: usize,
}

impl CaptureSlots {
    /// The slots as they are before the rules: with the headers that `captures` names.
    pub(crate) fn fill(&self, headers: &[Header<'_>]) -> Vec<Option<Vec<u8>>> {
        let mut slots: Vec<_> = self.specs.iter().map(|s| capture_value(headers, s)).collect();
        slots.resize(self.count, None);
        slots
    }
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
/// connection modes that close the server side, `X-Original-To` for `option originalto`, and
/// `Forwarded` for `option forwarded`. Copies of these that the client sent are replaced.
pub(crate) fn server_headers(opts: &SiteOptions, conn: &ClientConn, host: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if opts.connection != uniproxy_config::model::ConnMode::KeepAlive {
        out.push(("connection".to_string(), "close".to_string()));
    }
    if opts.originalto
        && let Some(addr) = conn.local.and_then(Addr::inet)
    {
        out.push(("x-original-to".to_string(), addr.to_string()));
    }
    if !opts.forwarded.is_empty() {
        out.push(("forwarded".to_string(), forwarded(&opts.forwarded, conn, host)));
    }
    out
}

/// The value of a `Forwarded` field (RFC 7239), in HAProxy's order and quoting.
fn forwarded(params: &[ForwardedParam], conn: &ClientConn, host: &[u8]) -> String {
    let has = |p| params.contains(&p);
    let node = |addr: Option<SocketAddr>, with_port: bool| match addr {
        None => "unknown".to_string(),
        Some(SocketAddr::V4(a)) if with_port => format!("\"{a}\""),
        Some(SocketAddr::V4(a)) => a.ip().to_string(),
        Some(SocketAddr::V6(a)) if with_port => format!("\"[{}]:{}\"", a.ip(), a.port()),
        Some(SocketAddr::V6(a)) => format!("\"[{}]\"", a.ip()),
    };
    let mut parts = Vec::with_capacity(4);
    if has(ForwardedParam::Proto) {
        parts.push(format!("proto={}", if conn.https() { "https" } else { "http" }));
    }
    if has(ForwardedParam::Host) {
        // A quoted-string: the client chose these bytes.
        let quoted = String::from_utf8_lossy(host).replace('\\', "\\\\").replace('"', "\\\"");
        parts.push(format!("host=\"{quoted}\""));
    }
    if has(ForwardedParam::By) {
        parts.push(format!("by={}", node(conn.local.and_then(Addr::inet), has(ForwardedParam::ByPort))));
    }
    if has(ForwardedParam::For) {
        parts.push(format!("for={}", node(conn.peer.inet(), has(ForwardedParam::ForPort))));
    }
    parts.join(";")
}

#[cfg(test)]
mod tests {
    use uniproxy_core::greeting::Ends;

    use super::*;

    #[test]
    fn names_are_restricted_to_alnum_and_hyphen() {
        assert!(restricted_name_ok(b"X-Forwarded-For"));
        assert!(!restricted_name_ok(b"X_Forwarded"));
        assert!(!restricted_name_ok(b""));
        assert!(!restricted_name_ok(b"a b"));
    }

    #[test]
    fn forwarded_quotes_what_the_grammar_requires() {
        use ForwardedParam::*;
        let conn = |client: &str| {
            let ends = Ends { client: client.parse().unwrap(), local: "192.0.2.1:443".parse().ok() };
            ClientConn::plain(ends, std::time::Instant::now(), uniproxy_core::sessions::Session::unlisted(ends.client))
        };
        let v4 = conn("198.51.100.7:60138");
        assert_eq!(forwarded(&[Proto, For], &v4, b"a.test"), "proto=http;for=198.51.100.7");
        assert_eq!(
            forwarded(&[For, ForPort, By, ByPort, Host, Proto], &v4, b"a.test:80"),
            "proto=http;host=\"a.test:80\";by=\"192.0.2.1:443\";for=\"198.51.100.7:60138\""
        );
        let v6 = conn("[2001:db8::1]:5000");
        assert_eq!(forwarded(&[For], &v6, b""), "for=\"[2001:db8::1]\"");
        assert_eq!(forwarded(&[For, ForPort], &v6, b""), "for=\"[2001:db8::1]:5000\"");
        assert_eq!(forwarded(&[Host], &v6, b"a\";for=evil"), "host=\"a\\\";for=evil\"", "a client cannot leave the quotes");
        let unix = ClientConn { local: None, ..v6 };
        assert_eq!(forwarded(&[By], &unix, b""), "by=unknown");
    }
}
