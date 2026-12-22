//! Rewriting message heads between client and server.
//!
//! The proxy re-serializes every head it forwards instead of copying bytes through.
//! That is what makes the strict parser a real defence: whatever two components might
//! read differently (duplicate lengths, odd whitespace, hop-by-hop tricks) never leaves
//! the proxy, because the bytes the server sees are produced here, in one canonical form.

use std::net::IpAddr;

use uniproxy_h1::{BodyKind, Header, Method, Request, Response, Version, is_hop_by_hop};

/// Does `name` appear in any `Connection` header? Such fields are hop-by-hop too
/// (RFC 9110 7.6.1) and must not be forwarded.
fn listed_in_connection(headers: &[Header<'_>], name: &[u8]) -> bool {
    headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case(b"connection"))
        .flat_map(|h| h.value.split(|&b| b == b','))
        .any(|tok| trim(tok).eq_ignore_ascii_case(name))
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

/// Headers the proxy sets itself; incoming copies are dropped so clients cannot spoof them.
const OWN: [&[u8]; 3] = [b"x-forwarded-for", b"x-forwarded-proto", b"x-forwarded-host"];

fn method_bytes<'b>(m: &Method<'b>) -> &'b [u8] {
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

/// Splits an absolute-form target into (authority, origin-form path). Origin-form and
/// `*` come back unchanged with no authority.
pub fn split_target(target: &[u8]) -> (Option<&[u8]>, &[u8]) {
    let Some(sep) = target.windows(3).position(|w| w == b"://") else {
        return (None, target);
    };
    let rest = &target[sep + 3..];
    let end = rest.iter().position(|&b| b == b'/' || b == b'?').unwrap_or(rest.len());
    let path = &rest[end..];
    (Some(&rest[..end]), if path.is_empty() { b"/" } else { path })
}

/// What the server needs to know about the request being forwarded.
pub struct Outgoing<'a> {
    pub client_ip: IpAddr,
    pub tls: bool,
    /// Host to send (from the absolute-form target or the Host header).
    pub host: &'a [u8],
    pub body: BodyKind,
    /// Keep `Upgrade` and `Connection: upgrade` (WebSocket and friends).
    pub upgrade: bool,
    /// Route rules: set / remove.
    pub set: &'a [(String, String)],
    pub remove: &'a [String],
}

/// Serializes the request head for the server: `HTTP/1.1`, origin-form target, one
/// canonical framing header, no hop-by-hop fields, proxy headers set by us.
pub fn request_head(req: &Request<'_, '_>, out: &Outgoing<'_>, buf: &mut Vec<u8>) {
    let (_, path) = split_target(req.target);
    buf.extend_from_slice(method_bytes(&req.method));
    buf.push(b' ');
    buf.extend_from_slice(path);
    buf.extend_from_slice(b" HTTP/1.1\r\nhost: ");
    buf.extend_from_slice(out.host);
    buf.extend_from_slice(b"\r\n");
    for h in req.headers {
        let name = h.name;
        let keep_upgrade = out.upgrade && name.eq_ignore_ascii_case(b"upgrade");
        if name.eq_ignore_ascii_case(b"host")
            || name.eq_ignore_ascii_case(b"content-length")
            || (!keep_upgrade && (is_hop_by_hop(name) || listed_in_connection(req.headers, name)))
            || OWN.iter().any(|o| name.eq_ignore_ascii_case(o))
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
    let mut ip = [0u8; 45];
    header(buf, b"x-forwarded-for", fmt_ip(out.client_ip, &mut ip));
    header(buf, b"x-forwarded-proto", if out.tls { b"https" } else { b"http" });
    header(buf, b"x-forwarded-host", out.host);
    for (n, v) in out.set {
        header(buf, n.as_bytes(), v.as_bytes());
    }
    buf.extend_from_slice(b"\r\n");
}

/// Adds one header line to a serialized request head (before its final blank line).
pub fn append_header(head: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    if head.ends_with(b"\r\n\r\n") {
        head.truncate(head.len() - 2);
        header(head, name, value);
        head.extend_from_slice(b"\r\n");
    }
}

/// Serializes a response head for the client.
///
/// `body` is the framing we will use towards the client; `close` adds
/// `Connection: close`; `upgrade` keeps the `Upgrade` header (101 responses);
/// `keep_length` is the server's `Content-Length` to keep on a bodiless response
/// (HEAD, 304), where it describes the representation rather than this message.
pub fn response_head(
    resp: &Response<'_, '_>,
    body: BodyKind,
    close: bool,
    upgrade: bool,
    keep_length: Option<Vec<u8>>,
    rules: &[&uniproxy_config::model::HeaderRules],
    buf: &mut Vec<u8>,
) {
    buf.extend_from_slice(b"HTTP/1.1 ");
    push_u16(buf, resp.status);
    buf.push(b' ');
    buf.extend_from_slice(resp.reason);
    buf.extend_from_slice(b"\r\n");
    for h in resp.headers {
        let name = h.name;
        let keep_upgrade = upgrade && name.eq_ignore_ascii_case(b"upgrade");
        if name.eq_ignore_ascii_case(b"content-length")
            || (!keep_upgrade && (is_hop_by_hop(name) || listed_in_connection(resp.headers, name)))
            || rules.iter().any(|r| {
                r.remove.iter().any(|n| name.eq_ignore_ascii_case(n.as_bytes()))
                    || r.set.iter().any(|(n, _)| name.eq_ignore_ascii_case(n.as_bytes()))
            })
        {
            continue;
        }
        header(buf, name, h.value);
    }
    // Site rules first, then route rules: a later `set` of the same name wins.
    for (i, r) in rules.iter().enumerate() {
        for (n, v) in &r.set {
            let overridden = rules[i + 1..].iter().any(|later| {
                later.set.iter().any(|(m, _)| m.eq_ignore_ascii_case(n))
                    || later.remove.iter().any(|m| m.eq_ignore_ascii_case(n))
            });
            if !overridden {
                header(buf, n.as_bytes(), v.as_bytes());
            }
        }
    }
    framing(buf, body);
    if let Some(len) = keep_length {
        header(buf, b"content-length", &len);
    }
    if upgrade {
        buf.extend_from_slice(b"connection: upgrade\r\n");
    } else if close {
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

fn push_u64(buf: &mut Vec<u8>, mut n: u64) {
    let mut tmp = [0u8; 20];
    let mut i = tmp.len();
    loop {
        i -= 1;
        tmp[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    buf.extend_from_slice(&tmp[i..]);
}

fn push_u16(buf: &mut Vec<u8>, n: u16) {
    push_u64(buf, u64::from(n));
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
    push_u16(&mut v, status);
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
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        404 => "Not Found",
        408 => "Request Timeout",
        413 => "Content Too Large",
        414 => "URI Too Long",
        421 => "Misdirected Request",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        _ => "Error",
    }
}

/// Is this an HTTP/1.0 exchange that cannot be kept alive?
pub fn http10(v: Version) -> bool {
    v == Version::Http10
}
