//! Rewriting message heads between client and server.
//!
//! The proxy re-serializes every head it forwards instead of copying bytes through.
//! That is what makes the strict parser a real defence: whatever two components might
//! read differently (duplicate lengths, odd whitespace, hop-by-hop tricks) never leaves
//! the proxy, because the bytes the server sees are produced here, in one canonical form.

use std::cell::Cell;
use std::net::IpAddr;

use uniproxy_h1::{BodyKind, Header, Method, Request, Response, Version, is_hop_by_hop};

use crate::client_conn::ClientConn;

/// The fields that the `Connection` headers of a message name. They are hop-by-hop too (RFC 9110 7.6.1)
/// and must not be forwarded.
struct Listed<'a> {
    headers: &'a [Header<'a>],
    /// They name more than what a connection is to do. Few do.
    fields: bool,
}

impl<'a> Listed<'a> {
    fn of(headers: &'a [Header<'a>]) -> Listed<'a> {
        let fields = Listed::tokens(headers).any(|t| !(t.is_empty() || t.eq_ignore_ascii_case(b"keep-alive") || t.eq_ignore_ascii_case(b"close")));
        Listed { headers, fields }
    }

    fn tokens<'h>(headers: &'h [Header<'h>]) -> impl Iterator<Item = &'h [u8]> {
        headers.iter().filter(|h| h.name.eq_ignore_ascii_case(b"connection")).flat_map(|h| h.value.split(|&b| b == b',')).map(trim)
    }

    /// (A field `Close` or `Keep-Alive` goes as well: the second is hop-by-hop by itself, and the first is
    /// none that anybody knows.)
    fn has(&self, name: &[u8]) -> bool {
        self.fields && Listed::tokens(self.headers).any(|t| t.eq_ignore_ascii_case(name))
    }
}

/// Whether `Connection` names a field that says what a cache may do with the message: nobody behind
/// the first proxy would know of it.
pub(crate) fn hides_from_caches(headers: &[Header<'_>]) -> bool {
    const FOR_CACHES: [&[u8]; 7] = [b"cache-control", b"pragma", b"expires", b"age", b"date", b"vary", b"set-cookie"];
    let listed = Listed::of(headers);
    listed.fields && FOR_CACHES.iter().any(|name| listed.has(name))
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

/// Splits an absolute-form target into (authority, origin-form path). Origin-form and
/// `*` come back unchanged with no authority.
pub fn split_target(target: &[u8]) -> (Option<&[u8]>, &[u8]) {
    // A path may name an address in its query: `/login?next=https://example.com/`.
    let scheme = target.iter().take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')).count();
    if scheme == 0 || !target[scheme..].starts_with(b"://") {
        return (None, target);
    }
    let sep = scheme;
    let rest = &target[sep + 3..];
    let end = rest.iter().position(|&b| b == b'/' || b == b'?').unwrap_or(rest.len());
    let path = &rest[end..];
    (Some(&rest[..end]), if path.is_empty() { b"/" } else { path })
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
    buf.extend_from_slice(path);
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
    if !ruled(b"x-forwarded-for") {
        match (via, out.client.peer.ip()) {
            (Some(via), _) if !via.chain.is_empty() => header(buf, b"x-forwarded-for", via.chain.as_bytes()),
            (_, Some(ip)) => header(buf, b"x-forwarded-for", fmt_ip(ip, &mut [0u8; 45])),
            (_, None) => {}
        }
    }
    if !ruled(b"x-forwarded-proto") {
        header(buf, b"x-forwarded-proto", if out.client.https() { b"https" } else { b"http" });
    }
    if !ruled(b"x-forwarded-host") {
        header(buf, b"x-forwarded-host", via.and_then(|v| v.host.as_deref()).unwrap_or(out.host));
    }
    // An upgrade keeps its own `Connection` field: `close` from a site option would end it.
    for (n, v) in out.set.iter().filter(|(n, _)| !is_host(n) && !(out.upgrade && n.eq_ignore_ascii_case("connection"))) {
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
    let replaced = |name: &[u8]| {
        rules.iter().any(|r| {
            r.remove.iter().any(|n| name.eq_ignore_ascii_case(n.as_bytes()))
                || r.set.iter().any(|(n, _)| name.eq_ignore_ascii_case(n.as_bytes()))
        })
    };
    let listed = Listed::of(resp.headers);
    for h in resp.headers {
        let hop = is_hop_by_hop(h.name) || listed.has(h.name);
        let kept = !hop || (upgrade && h.name.eq_ignore_ascii_case(b"upgrade"));
        if kept && !h.name.eq_ignore_ascii_case(b"content-length") && !replaced(h.name) {
            field(h.name, h.value);
        }
    }
    for (i, r) in rules.iter().enumerate() {
        for (n, v) in &r.set {
            let overridden = rules[i + 1..].iter().any(|later| {
                later.set.iter().any(|(m, _)| m.eq_ignore_ascii_case(n)) || later.remove.iter().any(|m| m.eq_ignore_ascii_case(n))
            });
            if !overridden {
                field(n.as_bytes(), v.as_bytes());
            }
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
