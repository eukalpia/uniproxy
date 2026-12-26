//! Per-site HTTP options and request identity: the compiled form of `options`,
//! `unique_id` and `captures` (configuration.txt 4.2 and 4.3).
//!
//! Everything here runs per request on the event loop, so it does no allocation beyond what the
//! request's own bytes need, and every bound comes from the configuration (capture length and
//! count are bounded at load time).

use std::net::SocketAddr;
use std::time::Duration;

use uniproxy_addr::Addr;
use uniproxy_config::model::{CaptureSpec, ForwardedParam, RestrictHdrNames, RuleText, SiteOptions};
use uniproxy_h1::Header;
use uniproxy_rules::LogFmt;
use uniproxy_rules::logfmt::RuleInfo;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx;

use crate::client_conn::ClientConn;
use crate::decide::BODY_SEEN;
use crate::reply::Wait;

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
    /// Its request rules and ACLs (those of its routes are in `HttpService::route_body`).
    pub body: BodyWatch,
    /// A response rule of the site or of one of its routes looks at the response body or waits for it.
    pub rules_see_response: bool,
    /// The last route of the site, if it has no conditions: for names that no route has.
    pub default_route: Option<usize>,
    /// A route of the site has a condition of its own (`if`, `unless`), which may read what the rules of
    /// the site have set.
    pub asks_for_routes: bool,
    /// A request rule of the site normalizes the target (`normalize-uri`). The dot segments and
    /// encodings that are refused at once elsewhere are given to the rules first. What is left
    /// of them is refused when the route is chosen.
    pub normalizes_uri: bool,
}

/// Whether the request rules of a list look at the body, which is then waited for before the first of
/// them. HAProxy has `option http-buffer-request` for this, and rules that silently never match without
/// it.
#[derive(Clone, Copy, Default)]
pub(crate) struct BodyWatch {
    sees: bool,
    /// The longest `wait-for-body` of the list, and whether one of them has `no-fail`.
    time: Duration,
    no_fail: bool,
}

impl BodyWatch {
    /// `texts`: all that belongs to the list. `set`: its rules.
    pub fn of<'t>(mut texts: impl Iterator<Item = &'t RuleText>, set: &uniproxy_rules::RuleSet) -> BodyWatch {
        let (time, no_fail) = set.body_wait();
        BodyWatch { sees: texts.any(|t| t.text.contains("req.body")), time, no_fail }
    }

    /// What to wait for before the rules run. `usual`: how long, if they do not say it.
    pub fn wait(&self, usual: Duration) -> Option<Wait> {
        // (A list that goes on without the body must not wait longer than it says.)
        let time = if self.no_fail { self.time } else { self.time.max(usual) };
        self.sees.then_some(Wait::Body { enough: BODY_SEEN, time, no_fail: self.no_fail })
    }
}

/// The same for the body of the response. `texts`: the response rules of the site and its routes, and what
/// they ask agents.
pub(crate) fn rules_see_response<'t>(site: &uniproxy_config::model::Site, mut texts: impl Iterator<Item = &'t RuleText>) -> bool {
    let acls = site.acls.iter().map(|a| &a.body).any(|t| t.text.contains("res.body"));
    acls || texts.any(|t| t.text.contains("res.body") || t.text.contains("wait-for-body"))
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
pub fn capture_value(headers: &[Header<'_>], spec: &CaptureSpec, response: bool) -> Option<Vec<u8>> {
    if let Some(cookie) = spec.cookie.as_deref() {
        return cookie_value(headers, cookie, response).map(|v| v[..v.len().min(spec.len)].to_vec());
    }
    let name = spec.header.as_deref()?;
    let h = headers.iter().find(|h| h.name.eq_ignore_ascii_case(name.as_bytes()))?;
    Some(h.value[..h.value.len().min(spec.len)].to_vec())
}

/// The value of cookie `name`: the last `name=value` of the request's `Cookie` fields, or the value
/// of the response's `Set-Cookie` field of that name. The last one counts, as HAProxy captures it.
fn cookie_value<'h>(headers: &[Header<'h>], name: &str, response: bool) -> Option<&'h [u8]> {
    let mut found = None;
    for h in headers {
        if response {
            if !h.name.eq_ignore_ascii_case(b"set-cookie") {
                continue;
            }
            let pair = h.value.split(|&b| b == b';').next().unwrap_or(b"");
            if let Some(value) = pair_value(pair, name.as_bytes()) {
                found = Some(value);
            }
        } else if h.name.eq_ignore_ascii_case(b"cookie") {
            for pair in h.value.split(|&b| b == b';') {
                if let Some(value) = pair_value(pair.trim_ascii(), name.as_bytes()) {
                    found = Some(value);
                }
            }
        }
    }
    found
}

/// `value` of `pair` when `pair` is `name=value` for this name.
fn pair_value<'p>(pair: &'p [u8], name: &[u8]) -> Option<&'p [u8]> {
    let eq = pair.iter().position(|&b| b == b'=')?;
    (pair[..eq].trim_ascii() == name).then(|| pair[eq + 1..].trim_ascii())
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
    pub(crate) fn fill(&self, headers: &[Header<'_>], response: bool) -> Vec<Option<Vec<u8>>> {
        let mut slots: Vec<_> = self.specs.iter().map(|s| capture_value(headers, s, response)).collect();
        slots.resize(self.count, None);
        slots
    }
}

/// The id of a request: the `unique_id` format rendered against the request as it is
/// when the rules start. Control bytes are removed so the id is safe in headers and logs.
pub(crate) fn render_unique_id(u: &UniqueIdRt, ctx: &dyn Ctx) -> Vec<u8> {
    let mut out = Vec::new();
    let mut scratch = Scratch::default();
    u.fmt.render(ctx, &RuleInfo(ctx), &mut scratch, &mut out);
    out.retain(|&b| b >= 0x20 && b != 0x7f);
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

/// Writes down, for the key of the cache, what [`server_headers`] tell the server of the address: the host that was asked
/// for, and where the client has connected to. It may make links of them.
pub(crate) fn tell_address(opts: &SiteOptions, conn: &ClientConn, host: &[u8], to: &mut Vec<u8>) {
    if opts.forwarded.contains(&ForwardedParam::Host) {
        to.extend_from_slice(b"\nhost ");
        to.extend_from_slice(host);
    }
    if (opts.originalto || opts.forwarded.contains(&ForwardedParam::By))
        && let Some(addr) = conn.local.and_then(Addr::inet)
    {
        to.extend_from_slice(format!("\nto {addr}").as_bytes());
    }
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
            ClientConn::plain(crate::FrontId::HTTP, ends, std::time::Instant::now(), uniproxy_core::sessions::Session::unlisted(ends.client))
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
