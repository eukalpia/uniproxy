//! The PARAMS of one request: the client's headers, the CGI variables of chapter 10.2 of the
//! HAProxy manual, and the `set-param` values the caller evaluated.
//!
//! Order of the parts: headers first, then the CGI variables that are not overridden, then the
//! `set-param` values. A `set-param` with a name that is already there replaces it. Names are
//! compared after the FastCGI mapping (`X-Foo` is `X_FOO`), so a client header can never take the
//! place of a variable the proxy sets: client headers arrive as `HTTP_*`, and two client headers
//! that map to the same name are joined with `, ` into one value.

use core::cmp::Ordering;
use core::fmt;
use core::ops::Range;
use std::net::SocketAddr;

use crate::error::FcgiError;
use crate::header::{Header, is_token, is_value, name_eq};
use crate::path::{check_decoded, split_target};
use crate::record::{PARAMS, RequestId};
use crate::stream::{Stream, normalize_byte};
use crate::writer::{Pairs, end_params};

/// The value of SERVER_SOFTWARE.
pub const SERVER_SOFTWARE: &str = "UniProxy";

/// Headers that are not passed unless the configuration asks for them: the hop-by-hop ones and the
/// credentials. The caller leaves out what `Connection` names, as for any other server.
const HIDDEN: &[&[u8]] = &[
    b"connection",
    b"keep-alive",
    b"authorization",
    b"proxy-authorization",
    b"proxy-authenticate",
    b"te",
    b"trailer",
    b"transfer-encoding",
    b"upgrade",
];

/// Passed to the application as `HTTP_PROXY`, which PHP and others read as the HTTP proxy to use
/// (httpoxy, CVE-2016-5385). Never passed, even when `pass-header` names it.
const NEVER_PASSED: &[u8] = b"proxy";

const BASIC: &[u8] = b"Basic";
const EMPTY: &[u8] = b"";

/// `name` as the application gets it: `Script-Name` is `SCRIPT_NAME`.
pub fn param_name(name: &str) -> String {
    name.bytes().map(|b| char::from(normalize_byte(b))).collect()
}

/// The application's own settings, from its configuration.
#[derive(Debug, Clone, Copy)]
pub struct Application<'a> {
    /// Document root. Must not be empty.
    pub docroot: &'a [u8],
    /// Appended to a script name that ends with `/`. May be empty.
    pub index: &'a [u8],
    /// Headers passed although they are hidden by default (`pass-header`), after the condition of
    /// each rule is met. Matched like the names of the headers.
    pub pass_headers: &'a [&'a [u8]],
}

/// The HTTP version of the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpVersion {
    /// `HTTP/1.0`
    Http10,
    /// `HTTP/1.1`
    Http11,
    /// `HTTP/2.0`
    Http2,
    /// `HTTP/3.0`
    Http3,
}

/// Where the script name and the path info are in the decoded path, from the `path-info`
/// expression. The ranges are of the decoded path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathSplit {
    /// The script name.
    pub script: Range<usize>,
    /// The path info, if the expression captured one.
    pub info: Option<Range<usize>>,
}

/// One request, from the point of view of the application.
#[derive(Debug, Clone)]
pub struct Request<'a> {
    /// The request method.
    pub method: &'a [u8],
    /// The request-target as sent. REQUEST_URI is this, and QUERY_STRING is after its `?`.
    pub target: &'a [u8],
    /// The HTTP version.
    pub version: HttpVersion,
    /// The client's header fields, in order.
    pub headers: &'a [Header<'a>],
    /// The client's address (REMOTE_ADDR and REMOTE_PORT), if it is known.
    pub client: Option<SocketAddr>,
    /// The address the client connected to (SERVER_PORT, and SERVER_NAME without a Host), if it is
    /// known.
    pub server: Option<SocketAddr>,
    /// The client connected with TLS: HTTPS is set.
    pub tls: bool,
    /// The length of the body. CONTENT_LENGTH is always sent.
    pub content_length: u64,
    /// The user whose password the proxy has checked, if it did: REMOTE_USER and AUTH_TYPE.
    pub remote_user: Option<&'a [u8]>,
    /// The path after [`crate::path::decode_path`].
    pub path: &'a [u8],
    /// The `path-info` split of `path`, or `None` when there is none or it did not match.
    pub split: Option<PathSplit>,
    /// The `set-param` values, with the value already evaluated. An empty value is ignored.
    pub extra: &'a [(&'a [u8], &'a [u8])],
}

/// Appends the PARAMS records of one request and the empty record that ends them.
///
/// On error `out` is cut back to its length before the call.
///
/// # Errors
///
/// [`FcgiError::BadPath`] if the path is not valid, [`FcgiError::BadSplit`] if the split is out of
/// the path, and [`FcgiError::BadField`] for a method, a target, a header name or value, or a
/// docroot that cannot be sent.
pub fn write_params(out: &mut Vec<u8>, id: RequestId, app: &Application<'_>, req: &Request<'_>) -> Result<(), FcgiError> {
    let start = out.len();
    let result = write_inner(out, id, app, req);
    if result.is_err() {
        out.truncate(start);
    }
    result
}

fn write_inner(out: &mut Vec<u8>, id: RequestId, app: &Application<'_>, req: &Request<'_>) -> Result<(), FcgiError> {
    check_script(req)?;
    if app.docroot.is_empty() || bad_text(app.docroot) || bad_text(app.index) {
        return Err(FcgiError::BadField);
    }
    check_request(req)?;
    let mut s = Stream::new(out, PARAMS, id.get());
    write_headers(&mut s, app.pass_headers, req)?;
    write_defaults(&mut s, app, req)?;
    write_extra(&mut s, req)?;
    s.finish();
    end_params(out, id);
    Ok(())
}

/// Checks the paths that `set-param` gives, as those of a request are checked.
pub(crate) fn check_paths(req: &Request<'_>) -> Result<(), FcgiError> {
    [&b"SCRIPT_NAME"[..], b"PATH_INFO"].into_iter().filter_map(|name| extra_value(req, name)).try_for_each(check_decoded)
}

/// Checks what is joined to the document root.
fn check_script(req: &Request<'_>) -> Result<(), FcgiError> {
    check_paths(req)?;
    let script_override = extra_value(req, b"SCRIPT_NAME");
    let info_override = extra_value(req, b"PATH_INFO");
    if let Some(split) = &req.split {
        let in_path = |r: &Range<usize>| r.start <= r.end && r.end <= req.path.len();
        if !in_path(&split.script) || split.info.as_ref().is_some_and(|r| !in_path(r)) {
            return Err(FcgiError::BadSplit);
        }
        // SCRIPT_NAME and non-empty PATH_INFO are joined onto DOCUMENT_ROOT; require a leading `/`
        // and reject `..` segments whenever the split values are used.
        if script_override.is_none() {
            if check_decoded(&req.path[split.script.clone()]).is_err() {
                return Err(FcgiError::BadSplit);
            }
            if info_override.is_none()
                && let Some(r) = &split.info
                && !r.is_empty()
                && check_decoded(&req.path[r.clone()]).is_err()
            {
                return Err(FcgiError::BadSplit);
            }
        }
    }
    Ok(())
}

fn bad_text(b: &[u8]) -> bool {
    b.iter().any(|&c| c < 0x20 || c == 0x7F)
}

/// Checks what every application is told.
pub(crate) fn check_request(req: &Request<'_>) -> Result<(), FcgiError> {
    check_decoded(req.path)?;
    if req.method.is_empty() || !is_token(req.method) || bad_text(req.target) {
        return Err(FcgiError::BadField);
    }
    for h in req.headers {
        if !is_token(h.name) || !is_value(h.value) {
            return Err(FcgiError::BadField);
        }
    }
    for (name, value) in req.extra {
        if name.is_empty() || !is_value(value) {
            return Err(FcgiError::BadField);
        }
    }
    if req.remote_user.is_some_and(bad_text) {
        return Err(FcgiError::BadField);
    }
    Ok(())
}

/// The client's headers. Headers with one FastCGI name are one parameter. They are brought
/// together by sorting: comparing each with each would let a client choose how long it takes.
pub(crate) fn write_headers(s: &mut impl Pairs, pass: &[&[u8]], req: &Request<'_>) -> Result<(), FcgiError> {
    let mut shown: Vec<&Header<'_>> = req.headers.iter().filter(|h| !same_name(h.name, b"content-length") && !is_hidden(pass, h)).collect();
    shown.sort_by(|a, b| by_param(a, b));
    for group in shown.chunk_by(|a, b| by_param(a, b).is_eq()) {
        let name = group[0].name;
        let parts: &[&[u8]] = if is_content_type(name) { &[b"CONTENT_TYPE"] } else { &[b"HTTP_", name] };
        if req.extra.iter().any(|(n, v)| !v.is_empty() && same_param_parts(n, parts)) {
            continue;
        }
        let total = group.iter().map(|h| h.value.len()).sum::<usize>() + 2 * (group.len() - 1);
        // HTTP/2 clients send a cookie in pieces (RFC 9113, 8.2.3).
        let between: &[u8] = if name_eq(name, b"cookie") { b"; " } else { b", " };
        let values = group.iter().enumerate().flat_map(|(i, h)| [if i > 0 { between } else { EMPTY }, h.value]);
        s.pair(parts, total, values)?;
    }
    Ok(())
}

fn is_content_type(name: &[u8]) -> bool {
    name_eq(name, b"content-type")
}

fn mapped(name: &[u8]) -> impl Iterator<Item = u8> {
    name.iter().map(|&b| normalize_byte(b))
}

/// The order that puts headers next to each other that are one parameter.
fn by_param(a: &Header<'_>, b: &Header<'_>) -> Ordering {
    is_content_type(a.name).cmp(&is_content_type(b.name)).then_with(|| mapped(a.name).cmp(mapped(b.name)))
}

fn is_hidden(pass: &[&[u8]], h: &Header<'_>) -> bool {
    if same_name(h.name, NEVER_PASSED) {
        return true;
    }
    HIDDEN.iter().any(|n| same_name(h.name, n)) && !pass.iter().any(|p| same_name(h.name, p))
}

/// A `Host` value without its port. The brackets of an IPv6 address stay (RFC 3875 4.1.14).
fn without_port(host: &[u8]) -> &[u8] {
    let from = host.iter().rposition(|&b| b == b']').unwrap_or(0);
    match host[from..].iter().position(|&b| b == b':') {
        Some(i) => &host[..from + i],
        None => host,
    }
}

/// The CGI variables that the proxy sets, unless a `set-param` replaces them.
fn write_defaults(s: &mut impl Pairs, app: &Application<'_>, req: &Request<'_>) -> Result<(), FcgiError> {
    let docroot = extra_value(req, b"DOCUMENT_ROOT").unwrap_or(app.docroot);
    let script_override = extra_value(req, b"SCRIPT_NAME");
    let info_override = extra_value(req, b"PATH_INFO");
    let split_script = req.split.as_ref().map_or(req.path, |sp| &req.path[sp.script.clone()]);
    let split_info = req.split.as_ref().and_then(|sp| sp.info.clone()).map(|r| &req.path[r]);
    // As in HAProxy: a script name given by set-param takes the path info with it.
    let info = if script_override.is_some() { info_override } else { info_override.or(split_info) };
    let script: [&[u8]; 2] = match script_override {
        Some(v) => [v, b""],
        None if split_script.ends_with(b"/") => [split_script, app.index],
        None => [split_script, b""],
    };
    let script_parts = &script[..];
    default(s, req, b"GATEWAY_INTERFACE", &[b"CGI/1.1"], true)?;
    default(s, req, b"DOCUMENT_ROOT", &[docroot], true)?;
    default(s, req, b"SCRIPT_NAME", script_parts, script_override.is_none())?;
    default(s, req, b"PATH_INFO", &[info.unwrap_or(EMPTY)], info.is_some() && info_override.is_none())?;
    default(s, req, b"SCRIPT_FILENAME", &[docroot, script_parts[0], script_parts[1]], true)?;
    let path_info = info.filter(|i| !i.is_empty());
    default(s, req, b"PATH_TRANSLATED", &[docroot, path_info.unwrap_or(EMPTY)], path_info.is_some())?;
    let mut length = Text::new();
    length.write(req.content_length);
    default(s, req, b"CONTENT_LENGTH", &[length.as_bytes()], true)?;
    write_common(s, req)
}

/// Those that do not depend on what the application is: of the request and of the connection.
pub(crate) fn write_common(s: &mut impl Pairs, req: &Request<'_>) -> Result<(), FcgiError> {
    let (_, query) = split_target(req.target);
    let mut srv_host = Text::new();
    let host = req.headers.iter().find(|h| name_eq(h.name, b"host")).map(|h| without_port(h.value)).filter(|v| !v.is_empty());
    let mut port = Text::new();
    port.write(match req.server {
        Some(at) => at.port(),
        None if req.tls => 443,
        None => 80,
    });
    if let Some(at) = req.server {
        srv_host.write(at.ip());
    }
    let server_name = host.unwrap_or(srv_host.as_bytes());
    let (mut client_ip, mut client_port) = (Text::new(), Text::new());
    if let Some(client) = req.client {
        client_ip.write(client.ip());
        client_port.write(client.port());
    }
    let version: &[u8] = match req.version {
        HttpVersion::Http10 => b"HTTP/1.0",
        HttpVersion::Http11 => b"HTTP/1.1",
        HttpVersion::Http2 => b"HTTP/2.0",
        HttpVersion::Http3 => b"HTTP/3.0",
    };
    default(s, req, b"AUTH_TYPE", &[BASIC], req.remote_user.is_some())?;
    default(s, req, b"REMOTE_USER", &[req.remote_user.unwrap_or(EMPTY)], req.remote_user.is_some())?;
    default(s, req, b"REQUEST_URI", &[req.target], true)?;
    default(s, req, b"REQUEST_METHOD", &[req.method], true)?;
    default(s, req, b"QUERY_STRING", &[query.unwrap_or(EMPTY)], query.is_some_and(|q| !q.is_empty()))?;
    default(s, req, b"SERVER_NAME", &[server_name], true)?;
    default(s, req, b"SERVER_PORT", &[port.as_bytes()], true)?;
    default(s, req, b"SERVER_PROTOCOL", &[version], true)?;
    default(s, req, b"REMOTE_ADDR", &[client_ip.as_bytes()], req.client.is_some())?;
    default(s, req, b"REMOTE_PORT", &[client_port.as_bytes()], req.client.is_some())?;
    default(s, req, b"SERVER_SOFTWARE", &[SERVER_SOFTWARE.as_bytes()], true)?;
    default(s, req, b"HTTPS", &[b"on"], req.tls)?;
    Ok(())
}

/// Writes a CGI variable unless `set-param` replaces it or it has no value.
fn default(s: &mut impl Pairs, req: &Request<'_>, name: &[u8], value: &[&[u8]], present: bool) -> Result<(), FcgiError> {
    let len: usize = value.iter().map(|p| p.len()).sum();
    if !present || len == 0 || extra_value(req, name).is_some() {
        return Ok(());
    }
    s.pair(&[name], len, value.iter().copied())
}

/// The `set-param` values, the last one of a name winning.
pub(crate) fn write_extra(s: &mut impl Pairs, req: &Request<'_>) -> Result<(), FcgiError> {
    for (i, (name, value)) in req.extra.iter().enumerate() {
        if value.is_empty() || req.extra[i + 1..].iter().any(|(n, v)| !v.is_empty() && same_name(n, name)) {
            continue;
        }
        s.pair(&[*name], value.len(), std::iter::once(*value))?;
    }
    Ok(())
}

/// The value of a `set-param` for a CGI name: the last non-empty one.
pub(crate) fn extra_value<'a>(req: &Request<'a>, name: &[u8]) -> Option<&'a [u8]> {
    req.extra.iter().rev().find(|(n, v)| !v.is_empty() && same_name(n, name)).map(|(_, v)| *v)
}

/// True if `a` and `b` are one FastCGI name: the same length, and the same bytes after the
/// mapping of [`crate::stream`].
fn same_name(a: &[u8], b: &[u8]) -> bool {
    same_param_parts(a, &[b])
}

fn same_param_parts(name: &[u8], parts: &[&[u8]]) -> bool {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    total == name.len()
        && parts
            .iter()
            .flat_map(|p| p.iter().copied())
            .zip(name.iter().copied())
            .all(|(a, b)| normalize_byte(a) == normalize_byte(b))
}

/// A number or an address written into a fixed buffer, without allocation.
pub(crate) struct Text {
    buf: [u8; 64],
    len: usize,
}

impl Text {
    pub(crate) fn new() -> Self {
        Text { buf: [0; 64], len: 0 }
    }

    pub(crate) fn write(&mut self, v: impl fmt::Display) {
        use fmt::Write as _;
        self.len = 0;
        let _ = write!(self, "{v}");
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl fmt::Write for Text {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len + s.len();
        if end > self.buf.len() {
            return Err(fmt::Error);
        }
        self.buf[self.len..end].copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}
