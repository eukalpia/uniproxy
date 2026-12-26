//! Replies built by `deny`, `return`, `tarpit`, `auth` and `redirect`: the reply itself, its
//! redirect target, and the quoting and reason phrases of the status line.

use std::time::Duration;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx;
use crate::uri;
use super::render;
use crate::logfmt::{RuleInfo, put_safe};
use crate::rule::{Cookie, ErrorPage, Payload, Redirect, RedirectKind, ReplyKind, ReplySpec};

/// A reply built by `deny`, `return`, `tarpit`, `auth` or `redirect`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    /// The default reason phrase for `status`, or empty for an unknown code.
    pub reason: String,
    /// Header fields in order. Values are safe for a header line (see [`crate::logfmt`]).
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub body: Vec<u8>,
    /// How long to hold the request before answering (`tarpit` only).
    pub delay: Option<Duration>,
    /// An error page the HTTP layer must render in place of `body` (`errorfile`,
    /// `errorfiles`, `default-errorfiles`). Headers are not used with an error page.
    pub error_page: Option<ErrorPage>,
    /// The request is refused (`deny`, `tarpit`), not just answered.
    pub refusal: bool,
}

pub(super) fn build_reply(
    spec: &ReplySpec,
    delay: Option<Duration>,
    view: &dyn Ctx,
    scratch: &mut Scratch,
) -> Reply {
    let mut headers = Vec::new();
    let mut body = Vec::new();
    let mut error_page = None;
    match &spec.payload {
        Payload::None => {}
        Payload::Raw(bytes) => {
            body.extend_from_slice(bytes);
            push_content_type(&mut headers, spec);
        }
        Payload::Fmt(fmt) => {
            fmt.render_raw(view, &RuleInfo(view), scratch, &mut body);
            push_content_type(&mut headers, spec);
        }
        Payload::Error(page) => error_page = Some(page.clone()),
    }
    if error_page.is_none() {
        for (name, fmt) in &spec.headers {
            headers.push((name.as_bytes().to_vec(), render(fmt, view, scratch, None)));
        }
    }
    Reply {
        status: spec.status,
        reason: reason_phrase(spec.status).to_owned(),
        headers,
        body,
        delay,
        error_page,
        refusal: matches!(spec.kind, ReplyKind::Deny | ReplyKind::Tarpit),
    }
}

fn push_content_type(headers: &mut Vec<(Vec<u8>, Vec<u8>)>, spec: &ReplySpec) {
    if let Some(ct) = &spec.content_type {
        headers.push((b"Content-Type".to_vec(), ct.as_bytes().to_vec()));
    }
}

/// The path of a location with the slash of `append-slash` (before the query), and the query
/// unless `drop-query` removes it.
fn tail_of(r: &Redirect, parts: &uri::UriParts<'_>, path: &[u8]) -> Vec<u8> {
    let mut path = path.to_vec();
    if r.append_slash && !path.ends_with(b"/") {
        path.push(b'/');
    }
    let query = if r.drop_query { None } else { parts.query };
    uri::join(b"", &path, query)
}

/// HAProxy's `http_redirect_protect_self_path`: a path that starts with `//` or `/\\`.
fn is_self_path(path: &[u8]) -> bool {
    path.len() >= 2 && path[0] == b'/' && (path[1] == b'/' || path[1] == b'\\')
}

/// RFC 3986 scheme: `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`.
fn is_scheme(scheme: &[u8]) -> bool {
    matches!(
        scheme.split_first(),
        Some((first, rest))
            if first.is_ascii_alphabetic()
                && rest.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    )
}

/// The redirect reply, or `None` when `ignore-empty` skips an empty target.
pub(super) fn build_redirect(r: &Redirect, view: &dyn Ctx, scratch: &mut Scratch) -> Option<Reply> {
    let target = render(&r.target, view, scratch, None);
    if r.ignore_empty && target.is_empty() {
        return None;
    }
    let url = view.url().unwrap_or(b"");
    let parts = uri::split(url);
    let location = match r.kind {
        RedirectKind::Location => {
            let mut loc = target;
            if let Some(q) = parts.query.filter(|q| r.keep_query && !q.is_empty()) {
                loc.push(if loc.contains(&b'?') { b'&' } else { b'?' });
                loc.extend_from_slice(q);
            }
            loc
        }
        RedirectKind::Prefix => {
            // (`OPTIONS *` is about the server itself, an address without a path: RFC 9112 3.2.4.)
            let tail = tail_of(r, &parts, if parts.path == b"*" { b"/" } else { parts.path });
            let mut loc = if target == b"/" { Vec::new() } else { target };
            if loc.is_empty() {
                if !tail.starts_with(b"/") {
                    loc.push(b'/');
                } else if is_self_path(&tail) {
                    // Nothing in front of the path: "//host" would be a location on another host.
                    loc.extend_from_slice(b"/.");
                }
            }
            loc.extend_from_slice(&tail);
            loc
        }
        RedirectKind::Scheme => {
            if !is_scheme(&target) {
                return Some(super::bad_request());
            }
            let host = header_value(view, b"host").unwrap_or(b"");
            if !uri::is_valid_host(host) {
                // The Host is copied into the location: a missing or malformed Host is refused.
                return Some(super::bad_request());
            }
            let path: &[u8] = if parts.path.is_empty() || parts.path == b"*" {
                b"/"
            } else {
                parts.path
            };
            let tail = tail_of(r, &parts, path);
            let mut loc = target;
            loc.extend_from_slice(b"://");
            loc.extend_from_slice(host);
            loc.extend_from_slice(&tail);
            loc
        }
    };

    let mut headers = Vec::with_capacity(1 + r.cookies.len());
    let mut safe = Vec::with_capacity(location.len());
    put_safe(&mut safe, &location);
    headers.push((b"Location".to_vec(), safe));
    for cookie in &r.cookies {
        let mut value = Vec::new();
        match cookie {
            Cookie::Raw(text) => put_safe(&mut value, text),
            Cookie::Fmt(fmt) => fmt.render(view, &RuleInfo(view), scratch, &mut value),
            Cookie::Clear(text) => {
                put_safe(&mut value, text);
                value.extend_from_slice(b"; Max-Age=0");
            }
        }
        headers.push((b"Set-Cookie".to_vec(), value));
    }
    Some(Reply {
        status: r.code,
        reason: reason_phrase(r.code).to_owned(),
        headers,
        body: Vec::new(),
        delay: None,
        error_page: None,
        refusal: false,
    })
}

fn header_value<'c>(view: &'c dyn Ctx, name: &[u8]) -> Option<&'c [u8]> {
    (0..view.req_header_count())
        .filter_map(|i| view.req_header(i))
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
}

/// A quoted-string as RFC 9110 allows it: `"` and `\` are escaped, control bytes encoded.
pub(super) fn put_quoted_string(out: &mut Vec<u8>, s: &[u8]) {
    out.push(b'"');
    for &b in s {
        if b == b'"' || b == b'\\' {
            out.push(b'\\');
            out.push(b);
        } else {
            put_safe(out, &[b]);
        }
    }
    out.push(b'"');
}

/// The default reason phrase of a status code (RFC 9110 and the codes HAProxy uses).
pub fn reason_phrase(code: u16) -> &'static str {
    match code {
        100 => "Continue",
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        300 => "Multiple Choices",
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
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        410 => "Gone",
        411 => "Length Required",
        413 => "Content Too Large",
        414 => "URI Too Long",
        425 => "Too Early",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}
