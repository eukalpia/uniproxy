//! Layer 5/6 fetches: raw buffer contents (configuration.txt 7.3.5). They read the bytes a
//! context exposes through [`Ctx::req_payload`] and [`Ctx::res_payload`]. Those bytes are
//! ephemeral and can grow, so each fetch is paired with a [`Volatility`] that the condition layer
//! reads to decide whether a miss means "wait for more data".

use std::borrow::Cow;

use uniproxy_h1::{Header, Limits, Status, parse_request};

use crate::ctx::Ctx;
use crate::fetch::Volatility;
use crate::rdp;
use crate::sample::{Arg, Sample};
use crate::tls;
use crate::wire::Parse;

/// `payload(<offset>,0)` reads to the end of the buffer, which grows; a fixed length is `Partial`.
pub(super) fn payload_window(args: &[Arg]) -> Volatility {
    match args.get(1) {
        Some(Arg::Int(0)) => Volatility::Growing,
        _ => Volatility::Partial,
    }
}

/// `offset` bytes into `buf`, `len` of them, or to the end when `len` is 0. `None` when the window
/// is not (yet) in the buffer or the arguments are out of range.
fn window(buf: &[u8], offset: i64, len: i64) -> Option<&[u8]> {
    let off = usize::try_from(offset).ok()?;
    if off > buf.len() {
        return None;
    }
    if len == 0 {
        return Some(&buf[off..]);
    }
    let len = usize::try_from(len).ok()?;
    let end = off.checked_add(len)?;
    buf.get(off..end)
}

fn int_arg(args: &[Arg], i: usize) -> Option<i64> {
    match args.get(i)? {
        Arg::Int(v) => Some(*v),
        _ => None,
    }
}

fn bytes_out(b: &[u8]) -> Sample<'_> {
    Sample::Bin(Cow::Borrowed(b))
}

/// `req.len`: the number of request bytes buffered so far.
pub(super) fn req_len<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Int(ctx.req_payload()?.len() as i64))
}

/// `res.len`: the number of response bytes buffered so far.
pub(super) fn res_len<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Int(ctx.res_payload()?.len() as i64))
}

/// `req.proto_http`: a parsed request, or bytes that the request parser takes as a whole head.
/// Without a value while a head may still be on its way.
pub(super) fn req_proto_http<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    if ctx.http_version().is_some() {
        return Some(Sample::Bool(true));
    }
    let buf = ctx.req_payload()?;
    let mut headers = [Header::default(); 101];
    match parse_request(buf, &Limits::default(), &mut headers) {
        Ok(Status::Complete { .. }) => Some(Sample::Bool(true)),
        Ok(Status::Partial) => None,
        Err(_) => Some(Sample::Bool(false)),
    }
}

/// `req.payload(<offset>,<length>)`.
pub(super) fn req_payload<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let buf = ctx.req_payload()?;
    let w = window(buf, int_arg(args, 0)?, int_arg(args, 1)?)?;
    Some(bytes_out(w))
}

/// `res.payload(<offset>,<length>)`.
pub(super) fn res_payload<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let buf = ctx.res_payload()?;
    let w = window(buf, int_arg(args, 0)?, int_arg(args, 1)?)?;
    Some(bytes_out(w))
}

/// `payload(<offset>,<length>)`: of the response where a response is judged, else of the request.
pub(super) fn payload<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    if ctx.in_response() { res_payload(ctx, args) } else { req_payload(ctx, args) }
}

/// `payload_lv(...)`, likewise.
pub(super) fn payload_lv_of_either<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let buf = if ctx.in_response() { ctx.res_payload() } else { ctx.req_payload() };
    payload_lv(buf?, args).map(bytes_out)
}

/// `req.payload_lv(<offset1>,<length>[,<offset2>])`: a block whose size is the big-endian value of
/// `<length>` bytes at `<offset1>`. The block starts at `<offset2>`, or just after the length
/// field. A `+N` or `-N` second offset is relative to the end of the length field.
pub(super) fn req_payload_lv<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let buf = ctx.req_payload()?;
    payload_lv(buf, args).map(bytes_out)
}

fn payload_lv<'b>(buf: &'b [u8], args: &[Arg]) -> Option<&'b [u8]> {
    let at = int_arg(args, 0)?;
    let width = int_arg(args, 1)?;
    if !(1..=4).contains(&width) {
        return None;
    }
    let field = window(buf, at, width)?;
    let size = field
        .iter()
        .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
    let base = usize::try_from(at).ok()?.checked_add(field.len())?;
    let start = match args.get(2) {
        None => base,
        Some(Arg::Int(v)) => usize::try_from(*v).ok()?,
        Some(Arg::Str(s)) => {
            let (sign, digits) = match s.as_bytes().first()? {
                b'+' => (1i64, &s[1..]),
                b'-' => (-1i64, &s[1..]),
                _ => return None,
            };
            let n: i64 = digits.parse().ok()?;
            let shifted = i64::try_from(base).ok()?.checked_add(sign * n)?;
            usize::try_from(shifted).ok()?
        }
        Some(_) => return None,
    };
    let end = start.checked_add(size)?;
    buf.get(start..end)
}

/// `req.ssl_sni`: the first `host_name` of the ClientHello at the start of the request.
pub(super) fn req_ssl_sni<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    match tls::client_hello(ctx.req_payload()?) {
        Parse::Complete(ch) => ch.sni.map(Sample::Str),
        _ => None,
    }
}

/// `req.ssl_ver`: the `legacy_version` of the ClientHello as `(major << 16) + minor`, HAProxy's
/// encoding (payload.c), so `3.1` in an ACL and integers copied from haproxy.cfg both match.
pub(super) fn req_ssl_ver<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    match tls::client_hello(ctx.req_payload()?) {
        Parse::Complete(ch) => {
            let v = ch.legacy_version;
            Some(Sample::Int((i64::from(v >> 8) << 16) + i64::from(v & 0xff)))
        }
        _ => None,
    }
}

/// `req.ssl_hello_type`: the handshake message type (1 for a ClientHello).
pub(super) fn req_ssl_hello_type<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    hello_type(ctx.req_payload()?)
}

/// `res.ssl_hello_type` and `rep_ssl_hello_type`: the same reading of the response buffer.
pub(super) fn res_ssl_hello_type<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    hello_type(ctx.res_payload()?)
}

fn hello_type(buf: &[u8]) -> Option<Sample<'_>> {
    match tls::handshake_type(buf) {
        Parse::Complete(t) => Some(Sample::Int(i64::from(t))),
        _ => None,
    }
}

/// The first ClientHello's ALPN extension, read from the request buffer.
fn hello_alpn(ctx: &dyn Ctx) -> Option<Cow<'_, [u8]>> {
    match tls::client_hello(ctx.req_payload()?) {
        Parse::Complete(ch) => ch.alpn,
        _ => None,
    }
}

/// `req.ssl_alpn`: the first ALPN protocol name the client sent.
pub(super) fn req_ssl_alpn<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    match hello_alpn(ctx)? {
        Cow::Borrowed(data) => tls::alpn_names(data).next().map(|n| Sample::Str(Cow::Borrowed(n))),
        Cow::Owned(data) => tls::alpn_names(&data).next().map(|n| Sample::Str(Cow::Owned(n.to_vec()))),
    }
}

/// `req.ssl_alpn` in an ACL: every protocol name, in order.
pub(super) fn req_ssl_alpn_each<'c>(ctx: &'c dyn Ctx, _args: &[Arg], f: &mut dyn FnMut(Sample<'c>) -> bool) -> bool {
    match hello_alpn(ctx) {
        Some(Cow::Borrowed(data)) => tls::alpn_names(data).any(|name| f(Sample::Str(Cow::Borrowed(name)))),
        Some(Cow::Owned(data)) => tls::alpn_names(&data).any(|name| f(Sample::Str(Cow::Owned(name.to_vec())))),
        None => false,
    }
}

/// `req.ssl_ec_ext`: the client sent the elliptic curves extension.
pub(super) fn req_ssl_ec_ext<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    match tls::client_hello(ctx.req_payload()?) {
        Parse::Complete(ch) => Some(Sample::Bool(ch.ec_ext)),
        _ => None,
    }
}

/// `req.ssl_cipherlist`: the cipher suites the client offers, as the bytes of its list.
pub(super) fn req_ssl_cipherlist<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    match tls::client_hello(ctx.req_payload()?) {
        Parse::Complete(ch) => Some(Sample::Bin(ch.cipher_suites)),
        _ => None,
    }
}

/// `req.ssl_supported_groups`: the supported groups list of the client, as bytes.
pub(super) fn req_ssl_supported_groups<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    match tls::client_hello(ctx.req_payload()?) {
        Parse::Complete(ch) => ch.supported_groups.map(Sample::Bin),
        _ => None,
    }
}

/// `req.ssl_sigalgs`: the signature algorithms list of the client, as bytes.
pub(super) fn req_ssl_sigalgs<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    match tls::client_hello(ctx.req_payload()?) {
        Parse::Complete(ch) => ch.sigalgs.map(Sample::Bin),
        _ => None,
    }
}

/// `req.ssl_keyshare_groups`: the group of each key share the client sent, two bytes each.
pub(super) fn req_ssl_keyshare_groups<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    match tls::client_hello(ctx.req_payload()?) {
        Parse::Complete(ch) => tls::keyshare_groups(&ch.keyshare?).map(|g| Sample::Bin(Cow::Owned(g))),
        _ => None,
    }
}

/// `req.ssl_st_ext`: 0 without the SessionTicket extension, 1 with an empty one, 2 with a ticket.
pub(super) fn req_ssl_st_ext<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    match tls::client_hello(ctx.req_payload()?) {
        Parse::Complete(ch) => Some(Sample::Int(match ch.ticket_len {
            None => 0,
            Some(0) => 1,
            Some(_) => 2,
        })),
        _ => None,
    }
}

/// `req.rdp_cookie([<name>])`: the value of the first RDP cookie. With a name, the cookie must
/// have that name (case-insensitively).
pub(super) fn req_rdp_cookie<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let c = match rdp::cookie(ctx.req_payload()?) {
        Parse::Complete(c) => c,
        _ => return None,
    };
    if let Some(wanted) = args.first() {
        let wanted = match wanted {
            Arg::Str(s) => s.clone(),
            Arg::Int(v) => v.to_string(),
            Arg::Net(..) => return None,
        };
        if !c.name.eq_ignore_ascii_case(wanted.as_bytes()) {
            return None;
        }
    }
    Some(Sample::Str(Cow::Borrowed(c.value)))
}

/// `req.rdp_cookie_cnt([<name>])`: 1 when the first RDP cookie is there (with that name, if one is
/// given), else 0. While the connection request is still arriving there is no answer yet.
pub(super) fn req_rdp_cookie_cnt<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    if req_rdp_cookie(ctx, args).is_some() {
        return Some(Sample::Int(1));
    }
    let arriving = match ctx.req_payload() {
        Some(buf) => matches!(rdp::cookie(buf), Parse::Partial),
        None => true,
    };
    if arriving && ctx.payload_may_change() {
        return None;
    }
    Some(Sample::Int(0))
}

/// `res.payload_lv(<offset1>,<length>[,<offset2>])`, as [`req_payload_lv`] for the response.
pub(super) fn res_payload_lv<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let buf = ctx.res_payload()?;
    payload_lv(buf, args).map(bytes_out)
}
