//! Rewriting message heads between client and server.
//!
//! The proxy re-serializes every head it forwards instead of copying bytes through.
//! That is what makes the strict parser a real defence: whatever two components might
//! read differently (duplicate lengths, odd whitespace, hop-by-hop tricks) never leaves
//! the proxy, because the bytes the server sees are produced here, in one canonical form.

use std::borrow::Cow;
use std::cell::Cell;
use std::net::IpAddr;

use uniproxy_h1::{BodyKind, Header, Method, Request, Response, Version, is_hop_by_hop};

use crate::client_conn::ClientConn;

/// The fields that the `Connection` headers of a message name. They are hop-by-hop too (RFC 9110 7.6.1)
/// and must not be forwarded.
struct Listed<'a> {
    /// Sorted, deduplicated custom tokens named in `Connection`. Empty (zero allocation) on the
    /// common path where `Connection` is absent or only names `keep-alive`/`close`.
    tokens: Vec<&'a [u8]>,
}

fn cmp_ascii_ci(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    a.iter().map(u8::to_ascii_lowercase).cmp(b.iter().map(u8::to_ascii_lowercase))
}

impl<'a> Listed<'a> {
    fn of(headers: &'a [Header<'a>]) -> Listed<'a> {
        let mut tokens = Vec::new();
        for t in Listed::tokens(headers) {
            if !(t.is_empty() || t.eq_ignore_ascii_case(b"keep-alive") || t.eq_ignore_ascii_case(b"close")) {
                tokens.push(t);
            }
        }
        if tokens.len() > 1 {
            tokens.sort_unstable_by(|a, b| cmp_ascii_ci(a, b));
            tokens.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
        }
        Listed { tokens }
    }

    fn tokens<'h>(headers: &'h [Header<'h>]) -> impl Iterator<Item = &'h [u8]> {
        headers.iter().filter(|h| h.name.eq_ignore_ascii_case(b"connection")).flat_map(|h| h.value.split(|&b| b == b',')).map(trim)
    }

    fn has_fields(&self) -> bool {
        !self.tokens.is_empty()
    }

    /// (A field `Close` or `Keep-Alive` goes as well: the second is hop-by-hop by itself, and the first is
    /// none that anybody knows.)
    fn has(&self, name: &[u8]) -> bool {
        !self.tokens.is_empty() && self.tokens.binary_search_by(|t| cmp_ascii_ci(t, name)).is_ok()
    }
}

/// Whether an authentication scheme in `value` proves who a connection is, and not who a request is
/// from: NTLM and Negotiate. (There may be several in it, in any order.)
pub(crate) fn proves_connection(value: &[u8]) -> bool {
    is_of_connection(value) || (memchr::memchr(b',', value).is_some() && schemes_of_connection(value).next().is_some())
}

/// The schemes of a list that prove who a connection is, each with what follows it. (HAProxy knows them by
/// the same four letters.)
pub(crate) fn schemes_of_connection(value: &[u8]) -> impl Iterator<Item = &[u8]> {
    value.split(|&b| b == b',').map(trim).filter(|one| is_of_connection(one))
}

fn is_of_connection(scheme: &[u8]) -> bool {
    scheme.get(..4).is_some_and(|s| s.eq_ignore_ascii_case(b"nego") || s.eq_ignore_ascii_case(b"ntlm"))
}

/// Whether a request with these fields signs in the connection to its server.
pub(crate) fn signs_in(headers: &[Header<'_>]) -> bool {
    headers.iter().any(|h| CREDENTIALS.iter().any(|name| h.name.eq_ignore_ascii_case(name)) && proves_connection(h.value))
}

/// The fields with which a client says who it is.
pub(crate) const CREDENTIALS: [&[u8]; 2] = [b"authorization", b"proxy-authorization"];

/// Whether `Connection` names a field that says what a cache may do with the message: nobody behind
/// the first proxy would know of it.
pub(crate) fn hides_from_caches(headers: &[Header<'_>]) -> bool {
    const FOR_CACHES: [&[u8]; 7] = [b"cache-control", b"pragma", b"expires", b"age", b"date", b"vary", b"set-cookie"];
    let listed = Listed::of(headers);
    listed.has_fields() && FOR_CACHES.iter().any(|name| listed.has(name))
}

/// Drops client fields named in `Connection` (other than framing, `Host`, `TE` and `Upgrade`) before
/// `http-request` rules run, so hop-by-hop client fields cannot survive alongside `add-header`.
/// Returns `None` on the common path where `Connection` names no custom fields.
pub(crate) fn strip_client_connection_fields<'a>(headers: &[Header<'a>]) -> Option<Vec<Header<'a>>> {
    let listed = Listed::of(headers);
    if !listed.has_fields() {
        return None;
    }
    let drop_req = |name: &[u8]| {
        listed.has(name)
            && !name.eq_ignore_ascii_case(b"connection")
            && !name.eq_ignore_ascii_case(b"keep-alive")
            && !name.eq_ignore_ascii_case(b"close")
            && !name.eq_ignore_ascii_case(b"upgrade")
            // (Whoever sends it has to name it there. It goes no further, but it is for us to read.)
            && !name.eq_ignore_ascii_case(b"te")
            && !name.eq_ignore_ascii_case(b"host")
            && !name.eq_ignore_ascii_case(b"content-length")
            && !name.eq_ignore_ascii_case(b"transfer-encoding")
    };
    if !headers.iter().any(|h| drop_req(h.name)) {
        return None;
    }
    Some(headers.iter().copied().filter(|h| !drop_req(h.name)).collect())
}

/// Drops a backend response's `Connection` header and the fields it nominates (except framing
/// fields still needed locally) before response rules, compression and cookies add headers, so a
/// backend cannot cause the proxy to strip its own added headers.
pub(crate) fn strip_server_connection_fields<'a>(headers: &[Header<'a>]) -> Option<Vec<Header<'a>>> {
    let listed = Listed::of(headers);
    if !listed.has_fields() {
        return None;
    }
    Some(
        headers
            .iter()
            .copied()
            .filter(|h| {
                !h.name.eq_ignore_ascii_case(b"connection")
                    && (!listed.has(h.name)
                        || h.name.eq_ignore_ascii_case(b"content-length")
                        || h.name.eq_ignore_ascii_case(b"transfer-encoding"))
            })
            .collect(),
    )
}

fn trim(mut s: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = s {
        s = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = s {
        s = rest;
    }
    s
}

/// Whether `name` is a framing or hop-by-hop header that the proxy writes itself.
pub(crate) fn is_framing_or_hop(name: &[u8]) -> bool {
    is_hop_by_hop(name) || name.eq_ignore_ascii_case(b"content-length")
}

/// What a client says about the hops before it is dropped, so that it cannot be spoofed: the
/// proxy sets these fields itself (`forwarded` with the option of that name). And
/// `http2-settings` belongs to an upgrade that is never passed on.
const DROPPED: [&[u8]; 5] = [b"x-forwarded-for", b"x-forwarded-proto", b"x-forwarded-host", b"forwarded", b"http2-settings"];

/// The method as it is written in a request line.
pub fn method_bytes<'b>(m: &Method<'b>) -> &'b [u8] {
    match m {
        Method::Get => b"GET",
        Method::Head => b"HEAD",
        Method::Post => b"POST",
        Method::Put => b"PUT",
        Method::Delete => b"DELETE",
        Method::Connect => b"CONNECT",
        Method::Options => b"OPTIONS",
        Method::Trace => b"TRACE",
        Method::Patch => b"PATCH",
        Method::Other(t) => t,
    }
}

/// The method written as `m`.
pub fn method_from(m: &[u8]) -> Method<'_> {
    match m {
        b"GET" => Method::Get,
        b"HEAD" => Method::Head,
        b"POST" => Method::Post,
        b"PUT" => Method::Put,
        b"DELETE" => Method::Delete,
        b"CONNECT" => Method::Connect,
        b"OPTIONS" => Method::Options,
        b"TRACE" => Method::Trace,
        b"PATCH" => Method::Patch,
        other => Method::Other(other),
    }
}

/// Splits an absolute-form target into `(authority, origin-form path)`. Origin-form and `*`
/// come back unchanged with no authority. An absolute-form target with a query and no path
/// (`http://example.com?a=1`) gets a leading `/` so the forwarded request line is valid.
pub fn split_target(target: &[u8]) -> (Option<&[u8]>, Cow<'_, [u8]>) {
    if target.starts_with(b"/") || target == b"*" {
        return (None, Cow::Borrowed(target));
    }
    // RFC 3986 3.1: scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ).
    if !target.first().is_some_and(u8::is_ascii_alphabetic) {
        return (None, Cow::Borrowed(target));
    }
    let scheme = target.iter().take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')).count();
    if !target[scheme..].starts_with(b"://") {
        return (None, Cow::Borrowed(target));
    }
    let rest = &target[scheme + 3..];
    let end = rest.iter().position(|&b| b == b'/' || b == b'?').unwrap_or(rest.len());
    let path = &rest[end..];
    let origin = if path.is_empty() {
        Cow::Borrowed(&b"/"[..])
    } else if path[0] == b'?' {
        let mut owned = Vec::with_capacity(1 + path.len());
        owned.push(b'/');
        owned.extend_from_slice(path);
        Cow::Owned(owned)
    } else {
        Cow::Borrowed(path)
    };
    (Some(&rest[..end]), origin)
}

/// What the server needs to know about the request being forwarded.
pub(crate) struct Outgoing<'a> {
    /// Who the request is from, for the `X-Forwarded-*` fields.
    pub client: &'a ClientConn,
    /// Host to send (from the absolute-form target or the Host header).
    pub host: &'a [u8],
    pub body: BodyKind,
    /// Keep `Upgrade` and `Connection: upgrade` (WebSocket and friends).
    pub upgrade: bool,
    /// Leave out the client's `traceparent` and `tracestate`: ours go in their place.
    pub retraced: bool,
    /// Drop the client's `Expect` header because `100 Continue` was already sent.
    pub strip_expect: bool,
    /// What the rules have made of the request.
    pub edits: Option<&'a uniproxy_rules::Edits>,
    /// Route rules: set / remove.
    pub set: &'a [(String, String)],
    pub remove: &'a [String],
}

/// Serializes the request head for the server: `HTTP/1.1`, origin-form target, one
/// canonical framing header, no hop-by-hop fields, proxy headers set by us or by a rule. What a
/// client says goes only as far as it may, but it cannot take away what a rule has written.
pub(crate) fn request_head(req: &Request<'_, '_>, out: &Outgoing<'_>, buf: &mut Vec<u8>) {
    let (_, path) = split_target(req.target);
    let is_host = |name: &str| name.eq_ignore_ascii_case("host");
    let host = out.set.iter().rev().find(|(n, _)| is_host(n)).map_or(out.host, |(_, v)| v.as_bytes());
    buf.extend_from_slice(method_bytes(&req.method));
    buf.push(b' ');
    buf.extend_from_slice(&path);
    buf.extend_from_slice(b" HTTP/1.1\r\nhost: ");
    buf.extend_from_slice(host);
    buf.extend_from_slice(b"\r\n");
    let listed = Listed::of(req.headers);
    let ruled = |name: &[u8]| out.edits.is_some_and(|e| e.wrote(name));
    for h in req.headers {
        let name = h.name;
        let keep_upgrade = out.upgrade && name.eq_ignore_ascii_case(b"upgrade");
        if name.eq_ignore_ascii_case(b"host")
            || name.eq_ignore_ascii_case(b"content-length")
            || (out.strip_expect && name.eq_ignore_ascii_case(b"expect") && !ruled(name))
            || (out.retraced && (name.eq_ignore_ascii_case(b"traceparent") || name.eq_ignore_ascii_case(b"tracestate")) && !ruled(name))
            || (!keep_upgrade && is_hop_by_hop(name))
            || ((listed.has(name) || DROPPED.iter().any(|o| name.eq_ignore_ascii_case(o))) && !keep_upgrade && !ruled(name))
            || out.remove.iter().any(|r| name.eq_ignore_ascii_case(r.as_bytes()))
            || out.set.iter().any(|(n, _)| name.eq_ignore_ascii_case(n.as_bytes()))
        {
            continue;
        }
        header(buf, name, h.value);
    }
    framing(buf, out.body);
    if out.upgrade {
        buf.extend_from_slice(b"connection: upgrade\r\n");
    }
    let via = out.client.via.as_ref();
    // The configuration may have another word about the client, or none.
    let of_route = |name: &[u8]| out.set.iter().map(|(n, _)| n).chain(out.remove).any(|n| name.eq_ignore_ascii_case(n.as_bytes()));
    let ours = |name: &[u8]| !ruled(name) && !of_route(name);
    if ours(b"x-forwarded-for") {
        match (via, out.client.peer.ip()) {
            (Some(via), _) if !via.chain.is_empty() => header(buf, b"x-forwarded-for", via.chain.as_bytes()),
            (_, Some(ip)) => header(buf, b"x-forwarded-for", fmt_ip(ip, &mut [0u8; 45])),
            (_, None) => {}
        }
    }
    if ours(b"x-forwarded-proto") {
        header(buf, b"x-forwarded-proto", if out.client.https() { b"https" } else { b"http" });
    }
    if ours(b"x-forwarded-host") {
        header(buf, b"x-forwarded-host", via.and_then(|v| v.host.as_deref()).unwrap_or(out.host));
    }
    // An upgrade keeps its own `Connection` field: `close` from a site option would end it.
    // Other framing or hop-by-hop headers are owned by the proxy and never emitted from `set`.
    for (n, v) in out.set.iter().filter(|(n, v)| {
        !is_host(n)
            && if n.eq_ignore_ascii_case("connection") {
                !out.upgrade && v.eq_ignore_ascii_case("close")
            } else {
                !is_framing_or_hop(n.as_bytes())
            }
    }) {
        header(buf, n.as_bytes(), v.as_bytes());
    }
    buf.extend_from_slice(b"\r\n");
}

/// Serializes a 103 Early Hints head for an HTTP/1.1 client: the fields of one rule run, no body.
pub(crate) fn early_hint_head(fields: &[(Vec<u8>, Vec<u8>)], buf: &mut Vec<u8>) {
    buf.extend_from_slice(b"HTTP/1.1 103 Early Hints\r\n");
    for (name, value) in fields {
        header(buf, name, value);
    }
    buf.extend_from_slice(b"\r\n");
}

/// Writes each header name of a serialized head that is in `names` as `names` has it (HAProxy
/// `h1-case-adjust`): only the case changes, so the head stays in its place.
pub(crate) fn adjust_case(head: &mut [u8], names: &[String]) {
    if names.is_empty() {
        return;
    }
    // The first line is the request or status line.
    let mut at = head.iter().position(|&b| b == b'\n').map_or(head.len(), |i| i + 1);
    while at < head.len() {
        let rest = &mut head[at..];
        let end = rest.iter().position(|&b| b == b'\n').map_or(rest.len(), |i| i + 1);
        let line = &mut rest[..end];
        // An empty line ends the head.
        if line.starts_with(b"\r\n") {
            return;
        }
        if let Some(colon) = line.iter().position(|&b| b == b':')
            && let Some(name) = names.iter().find(|n| n.as_bytes().eq_ignore_ascii_case(&line[..colon]))
        {
            line[..colon].copy_from_slice(name.as_bytes());
        }
        at += end;
    }
}

/// Adds one header line to a serialized request, whose head may be followed by a body.
pub fn insert_header(request: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    let Some(end) = memchr::memmem::find(request, b"\r\n\r\n") else { return };
    let mut line = Vec::with_capacity(name.len() + value.len() + 4);
    header(&mut line, name, value);
    request.splice(end + 2..end + 2, line);
}

/// The end-to-end fields of a response, as the client gets them: without hop-by-hop fields and
/// `Content-Length` (each protocol frames the body itself) and without the fields that `rules`
/// (the site's, then the route's) remove or replace; the rules' own fields come last, and a
/// later rule wins. `upgrade` keeps the `Upgrade` field of a 101.
pub fn end_to_end<'a>(
    resp: &Response<'a, 'a>,
    rules: &[&'a uniproxy_config::model::HeaderRules],
    upgrade: bool,
    mut field: impl FnMut(&'a [u8], &'a [u8]),
) {
    let listed = Listed::of(resp.headers);
    for h in resp.headers {
        let hop = is_hop_by_hop(h.name) || listed.has(h.name);
        let kept = !hop || (upgrade && h.name.eq_ignore_ascii_case(b"upgrade"));
        if kept && !h.name.eq_ignore_ascii_case(b"content-length") && !is_replaced(h.name, rules) {
            field(h.name, h.value);
        }
    }
    set_fields(rules, field);
}

/// `headers` with what `rules` (the site's, then the route's) make of them, for those who have to see what the client
/// will see. `None`: the rules say nothing.
pub(crate) fn ruled<'a>(headers: &[Header<'a>], rules: &[&'a uniproxy_config::model::HeaderRules]) -> Option<Vec<Header<'a>>> {
    if rules.iter().all(|r| r.set.is_empty() && r.remove.is_empty()) {
        return None;
    }
    let mut out: Vec<Header<'a>> = headers.iter().filter(|h| !is_replaced(h.name, rules)).copied().collect();
    set_fields(rules, |name, value| out.push(Header { name, value }));
    Some(out)
}

/// Whether `rules` remove the field, or set another one in its place.
fn is_replaced(name: &[u8], rules: &[&uniproxy_config::model::HeaderRules]) -> bool {
    let is_it = |n: &String| name.eq_ignore_ascii_case(n.as_bytes());
    rules.iter().any(|r| r.remove.iter().any(is_it) || r.set.iter().any(|(n, _)| is_it(n)))
}

/// The fields that `rules` set, without those of a rule that a later one takes back.
fn set_fields<'a>(rules: &[&'a uniproxy_config::model::HeaderRules], mut field: impl FnMut(&'a [u8], &'a [u8])) {
    for (i, r) in rules.iter().enumerate() {
        for (n, v) in r.set.iter().filter(|(n, _)| !is_framing_or_hop(n.as_bytes()) && !is_replaced(n.as_bytes(), &rules[i + 1..])) {
            field(n.as_bytes(), v.as_bytes());
        }
    }
}

/// Serializes an interim response head for an HTTP/1.1 client. It has no body, whatever it says.
pub(crate) fn interim_head(resp: &Response<'_, '_>, buf: &mut Vec<u8>) {
    buf.extend_from_slice(b"HTTP/1.1 ");
    push_u64(buf, u64::from(resp.status));
    buf.push(b' ');
    buf.extend_from_slice(resp.reason);
    buf.extend_from_slice(b"\r\n");
    end_to_end(resp, &[], false, |name, value| header(buf, name, value));
    buf.extend_from_slice(b"\r\n");
}

/// Serializes a response head for an HTTP/1.1 client.
pub(crate) fn response_head(h: &crate::exchange::Head<'_>, buf: &mut Vec<u8>) {
    buf.extend_from_slice(b"HTTP/1.1 ");
    push_u64(buf, u64::from(h.resp.status));
    buf.push(b' ');
    buf.extend_from_slice(h.resp.reason);
    buf.extend_from_slice(b"\r\n");
    h.fields(h.upgrade, |n, v| header(buf, n, v));
    framing(buf, h.body);
    if let Some(len) = h.keep_length {
        header(buf, b"content-length", len);
    }
    if h.upgrade {
        buf.extend_from_slice(b"connection: upgrade\r\n");
    } else if h.close {
        buf.extend_from_slice(b"connection: close\r\n");
    }
    buf.extend_from_slice(b"\r\n");
}

fn framing(buf: &mut Vec<u8>, body: BodyKind) {
    match body {
        BodyKind::Length(n) => {
            buf.extend_from_slice(b"content-length: ");
            push_u64(buf, n);
            buf.extend_from_slice(b"\r\n");
        }
        BodyKind::Chunked => buf.extend_from_slice(b"transfer-encoding: chunked\r\n"),
        BodyKind::None | BodyKind::UntilClose => {}
    }
}

fn header(buf: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    buf.extend_from_slice(name);
    buf.extend_from_slice(b": ");
    buf.extend_from_slice(value);
    buf.extend_from_slice(b"\r\n");
}

fn push_u64(buf: &mut Vec<u8>, n: u64) {
    buf.extend_from_slice(Digits::of(n).as_bytes());
}

/// A number as it is written, on the stack.
pub(crate) struct Digits {
    all: [u8; 20],
    from: usize,
}

impl Digits {
    pub fn of(mut n: u64) -> Digits {
        let mut digits = Digits { all: [b'0'; 20], from: 20 };
        loop {
            digits.from -= 1;
            digits.all[digits.from] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                return digits;
            }
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.all[self.from..]
    }
}

/// The value of a `date` field now. A thread writes it once in a second.
pub(crate) fn date_now() -> [u8; 29] {
    thread_local!(static LAST: Cell<(u64, [u8; 29])> = const { Cell::new((0, *b"Thu, 01 Jan 1970 00:00:00 GMT")) });
    let now = crate::decide::unix_now();
    let (at, date) = LAST.get();
    if at == now {
        return date;
    }
    let date = <[u8; 29]>::try_from(uniproxy_time::http_date(now as i64).as_bytes()).unwrap_or(date);
    LAST.set((now, date));
    date
}

fn fmt_ip(ip: IpAddr, out: &mut [u8; 45]) -> &[u8] {
    use std::io::Write;
    let mut cur = std::io::Cursor::new(&mut out[..]);
    let _ = write!(cur, "{ip}");
    let n = cur.position() as usize;
    &out[..n]
}

/// A complete response generated by the proxy itself (errors, redirects).
pub fn own_response(status: u16, extra: &[(&str, &str)], close: bool) -> Vec<u8> {
    let reason = reason(status);
    let body = format!("{status} {reason}\n");
    let mut v = Vec::with_capacity(160 + body.len());
    v.extend_from_slice(b"HTTP/1.1 ");
    push_u64(&mut v, u64::from(status));
    v.push(b' ');
    v.extend_from_slice(reason.as_bytes());
    v.extend_from_slice(b"\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: ");
    push_u64(&mut v, body.len() as u64);
    v.extend_from_slice(b"\r\n");
    for (n, val) in extra {
        header(&mut v, n.as_bytes(), val.as_bytes());
    }
    if close {
        v.extend_from_slice(b"connection: close\r\n");
    }
    v.extend_from_slice(b"\r\n");
    v.extend_from_slice(body.as_bytes());
    v
}

pub fn reason(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        101 => "Switching Protocols",
        103 => "Early Hints",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Content Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        416 => "Range Not Satisfiable",
        421 => "Misdirected Request",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        s if (200..300).contains(&s) => "Success",
        _ => "Error",
    }
}

/// Is this an HTTP/1.0 exchange that cannot be kept alive?
pub fn http10(v: Version) -> bool {
    v == Version::Http10
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listed_skips_alloc_on_common_connection_and_dedups_custom_tokens() {
        let common = [Header { name: b"connection", value: b"keep-alive, close" }];
        let listed = Listed::of(&common);
        assert!(!listed.has_fields());
        assert_eq!(listed.tokens.capacity(), 0);
        assert!(!listed.has(b"x-custom"));

        let repeated = format!("{}X-Custom", "a, ".repeat(4000));
        let headers = [Header { name: b"Connection", value: repeated.as_bytes() }];
        let listed = Listed::of(&headers);
        assert!(listed.has_fields());
        assert_eq!(listed.tokens.len(), 2);
        assert!(listed.has(b"x-custom"));
        assert!(listed.has(b"A"));
        assert!(!listed.has(b"x-other"));
    }
}
