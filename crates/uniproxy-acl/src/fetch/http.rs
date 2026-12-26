//! Layer 7 fetches (7.3.6): request target, headers, cookies, body and Basic authentication,
//! plus the response-side header, cookie and status fetches.
//!
//! Decisions the doc leaves open (also in the fetch rustdoc in `fetch.rs`):
//! - `hdr` / `req.hdr` count occurrences over comma parts (see `parse::parts`); `fhdr` over
//!   header lines. The default occurrence (no argument) is the last one.
//! - `hdr` with no name is not supported (the doc's ACL-only iteration form).
//! - `hdr` and `fhdr` follow the direction of the rule that runs them (`Ctx::in_response`):
//!   the response headers in an http-response rule. `hdr_val`, `hdr_cnt` and `hdr_ip` stay on
//!   the request, as the manual says for them.
//! - Cookies: named lookups return the last match, unnamed the first. Only `Set-Cookie`
//!   first segments count for `res.*`.
//! - `http_auth_*` use the first `Authorization` header. Only the Basic scheme is accepted
//!   (case-insensitive), and the credentials must be valid base64 that contains a colon.
//!   Secrets are returned to the caller only; nothing here logs or formats them.

use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::ctx::Ctx;
use crate::sample::{Arg, Sample};

use super::hash::sdbm_avalanche;
use super::parse::{
    Dir, authority, base64_decode, cookie_pairs, fields, name_value, nth_field, nth_part,
    origin_form, params, parse_decimal, parts, split_host_port, split_query, trim_ows,
};

/// Optional string argument at `i`. Outer `None`: present but not a string. `Some(None)`:
/// absent.
fn str_at(args: &[Arg], i: usize) -> Option<Option<&str>> {
    match args.get(i) {
        None => Some(None),
        Some(Arg::Str(s)) => Some(Some(s.as_str())),
        Some(_) => None,
    }
}

/// Optional integer argument at `i`, same convention as [`str_at`].
fn int_at(args: &[Arg], i: usize) -> Option<Option<i64>> {
    match args.get(i) {
        None => Some(None),
        Some(Arg::Int(v)) => Some(Some(*v)),
        Some(_) => None,
    }
}

fn count_sample(n: usize) -> Option<Sample<'static>> {
    i64::try_from(n).ok().map(Sample::Int)
}

fn borrowed(v: &[u8]) -> Option<Sample<'_>> {
    Some(Sample::Str(Cow::Borrowed(v)))
}

/// Name test for parameters and cookies: exact, or ASCII case-insensitive when `ci`.
fn name_matches(key: &[u8], wanted: Option<&str>, ci: bool) -> bool {
    match wanted {
        None => true,
        Some(w) if ci => key.eq_ignore_ascii_case(w.as_bytes()),
        Some(w) => key == w.as_bytes(),
    }
}

// --- Header fetches -------------------------------------------------------------------

/// `hdr(name[,occ])` / `fhdr(...)` family body for the comma-split and line-based forms.
fn comma_part<'c>(ctx: &'c dyn Ctx, dir: Dir, args: &[Arg]) -> Option<Sample<'c>> {
    let name = str_at(args, 0)??;
    let occ = int_at(args, 1)?.unwrap_or(-1);
    borrowed(nth_part(ctx, dir, name.as_bytes(), occ)?)
}

fn line_value<'c>(ctx: &'c dyn Ctx, dir: Dir, args: &[Arg]) -> Option<Sample<'c>> {
    let name = str_at(args, 0)??;
    let occ = int_at(args, 1)?.unwrap_or(-1);
    borrowed(nth_field(ctx, dir, name.as_bytes(), occ)?)
}

fn comma_value_as_int(ctx: &dyn Ctx, dir: Dir, args: &[Arg]) -> Option<Sample<'static>> {
    let name = str_at(args, 0)??;
    let occ = int_at(args, 1)?.unwrap_or(-1);
    parse_decimal(nth_part(ctx, dir, name.as_bytes(), occ)?).map(Sample::Int)
}

fn comma_count(ctx: &dyn Ctx, dir: Dir, args: &[Arg]) -> Option<Sample<'static>> {
    let name = str_at(args, 0)?;
    count_sample(parts(ctx, dir, name.map(str::as_bytes)).count())
}

fn line_count(ctx: &dyn Ctx, dir: Dir, args: &[Arg]) -> Option<Sample<'static>> {
    let name = str_at(args, 0)?;
    count_sample(fields(ctx, dir, name.map(str::as_bytes)).count())
}

/// Joins header names (one per line, in order) with the first byte of the delimiter.
fn header_names(ctx: &dyn Ctx, dir: Dir, args: &[Arg]) -> Option<Sample<'static>> {
    let delim = match str_at(args, 0)? {
        None => b',',
        Some(d) => *d.as_bytes().first()?,
    };
    let mut out = Vec::new();
    for (i, (name, _)) in fields(ctx, dir, None).enumerate() {
        if i > 0 {
            out.push(delim);
        }
        out.extend_from_slice(name);
    }
    Some(Sample::Str(Cow::Owned(out)))
}

pub(super) fn req_hdr<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    comma_part(ctx, Dir::Req, args)
}

/// The direction of `hdr` and `fhdr`: the response in an http-response rule, else the request.
fn by_direction(ctx: &dyn Ctx) -> Dir {
    if ctx.in_response() { Dir::Res } else { Dir::Req }
}

pub(super) fn hdr_by_direction<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    comma_part(ctx, by_direction(ctx), args)
}

pub(super) fn hdr_by_direction_each<'c>(
    ctx: &'c dyn Ctx,
    args: &[Arg],
    f: &mut dyn FnMut(Sample<'c>) -> bool,
) -> bool {
    each_value(ctx, by_direction(ctx), args, false, f)
}

pub(super) fn fhdr_by_direction<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    line_value(ctx, by_direction(ctx), args)
}

pub(super) fn fhdr_by_direction_each<'c>(
    ctx: &'c dyn Ctx,
    args: &[Arg],
    f: &mut dyn FnMut(Sample<'c>) -> bool,
) -> bool {
    each_value(ctx, by_direction(ctx), args, true, f)
}

pub(super) fn req_fhdr<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    line_value(ctx, Dir::Req, args)
}

pub(super) fn req_hdr_val<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    comma_value_as_int(ctx, Dir::Req, args)
}

pub(super) fn req_hdr_cnt<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    comma_count(ctx, Dir::Req, args)
}

pub(super) fn req_fhdr_cnt<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    line_count(ctx, Dir::Req, args)
}

pub(super) fn req_hdr_names<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    header_names(ctx, Dir::Req, args)
}

pub(super) fn res_hdr<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    comma_part(ctx, Dir::Res, args)
}

pub(super) fn res_fhdr<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    line_value(ctx, Dir::Res, args)
}

pub(super) fn res_hdr_val<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    comma_value_as_int(ctx, Dir::Res, args)
}

pub(super) fn res_hdr_cnt<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    comma_count(ctx, Dir::Res, args)
}

pub(super) fn res_fhdr_cnt<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    line_count(ctx, Dir::Res, args)
}

pub(super) fn res_hdr_names<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    header_names(ctx, Dir::Res, args)
}

// --- Cookies --------------------------------------------------------------------------

/// Named: last matching cookie. Unnamed: first cookie.
fn cookie_value<'c>(ctx: &'c dyn Ctx, dir: Dir, args: &[Arg]) -> Option<&'c [u8]> {
    let name = str_at(args, 0)?;
    let pairs = cookie_pairs(ctx, dir);
    let found = match name {
        Some(n) => pairs.filter(|&(k, _)| k == n.as_bytes()).last(),
        None => pairs.into_iter().next(),
    };
    found.map(|(_, v)| v)
}

fn cookie_text<'c>(ctx: &'c dyn Ctx, dir: Dir, args: &[Arg]) -> Option<Sample<'c>> {
    borrowed(cookie_value(ctx, dir, args)?)
}

fn cookie_as_int(ctx: &dyn Ctx, dir: Dir, args: &[Arg]) -> Option<Sample<'static>> {
    parse_decimal(cookie_value(ctx, dir, args)?).map(Sample::Int)
}

fn cookie_count(ctx: &dyn Ctx, dir: Dir, args: &[Arg]) -> Option<Sample<'static>> {
    let name = str_at(args, 0)?;
    count_sample(
        cookie_pairs(ctx, dir)
            .filter(|&(k, _)| name.is_none_or(|n| k == n.as_bytes()))
            .count(),
    )
}

fn cookie_names(ctx: &dyn Ctx, dir: Dir, args: &[Arg]) -> Option<Sample<'static>> {
    let delim = match str_at(args, 0)? {
        None => b',',
        Some(d) => *d.as_bytes().first()?,
    };
    let mut out = Vec::new();
    for (i, (name, _)) in cookie_pairs(ctx, dir).enumerate() {
        if i > 0 {
            out.push(delim);
        }
        out.extend_from_slice(name);
    }
    Some(Sample::Str(Cow::Owned(out)))
}

pub(super) fn req_cook<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    cookie_text(ctx, Dir::Req, args)
}

pub(super) fn req_cook_cnt<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    cookie_count(ctx, Dir::Req, args)
}

pub(super) fn req_cook_val<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    cookie_as_int(ctx, Dir::Req, args)
}

pub(super) fn req_cook_names<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    cookie_names(ctx, Dir::Req, args)
}

pub(super) fn res_cook<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    cookie_text(ctx, Dir::Res, args)
}

pub(super) fn res_cook_cnt<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    cookie_count(ctx, Dir::Res, args)
}

pub(super) fn res_cook_val<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    cookie_as_int(ctx, Dir::Res, args)
}

pub(super) fn res_cook_names<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    cookie_names(ctx, Dir::Res, args)
}

// --- Request target -------------------------------------------------------------------

pub(super) fn url<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    borrowed(ctx.url()?)
}

pub(super) fn method<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    borrowed(ctx.method()?)
}

fn path_of(origin: &[u8]) -> &[u8] {
    split_query(origin).0
}

fn identity(origin: &[u8]) -> &[u8] {
    origin
}

/// Applies `part` to the origin-form target. Borrows when the target is already in origin
/// form, and copies only when a `/` had to be added.
fn origin_part<'c>(url: &'c [u8], part: fn(&[u8]) -> &[u8]) -> Option<Sample<'c>> {
    match origin_form(url)? {
        Cow::Borrowed(origin) => borrowed(part(origin)),
        Cow::Owned(origin) => Some(Sample::Str(Cow::Owned(part(&origin).to_vec()))),
    }
}

pub(super) fn path<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    origin_part(ctx.url()?, path_of)
}

pub(super) fn pathq<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    origin_part(ctx.url()?, identity)
}

/// `query([with_qm])`: after the first `?`. Absent without `?`; empty when nothing follows.
/// With `with_qm` the `?` is included, but only when the query is not empty.
pub(super) fn query<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let url = ctx.url()?;
    let with_qm = match str_at(args, 0)? {
        None => false,
        Some("with_qm") => true,
        Some(_) => return None,
    };
    let q = url.iter().position(|&b| b == b'?')?;
    let after = &url[q + 1..];
    if with_qm && !after.is_empty() {
        borrowed(&url[q..])
    } else {
        borrowed(after)
    }
}

pub(super) fn req_ver<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    let version = ctx.http_version()?;
    let dot = version.iter().position(|&b| b == b'.')?;
    let (major, minor) = (&version[..dot], &version[dot + 1..]);
    let digits = |s: &[u8]| !s.is_empty() && s.iter().all(u8::is_ascii_digit);
    (digits(major) && digits(minor)).then_some(Sample::Str(Cow::Borrowed(version)))
}

/// `unique-id`: the request's id (`unique-id-format`).
pub(super) fn unique_id<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    borrowed(ctx.unique_id()?)
}

/// `trace_id`: the id of the request's trace (`tracing`).
pub(super) fn trace_id<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    borrowed(ctx.trace_id()?)
}

/// `span_id`: the id of the request's span.
pub(super) fn span_id<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    borrowed(ctx.span_id()?)
}

/// `capture.req.hdr(idx)`: request header capture slot `idx`.
pub(super) fn capture_req_hdr<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let idx = usize::try_from(int_at(args, 0)??).ok()?;
    ctx.capture_req(idx).map(Sample::Str)
}

/// `capture.res.hdr(idx)`: response header capture slot `idx`.
pub(super) fn capture_res_hdr<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let idx = usize::try_from(int_at(args, 0)??).ok()?;
    ctx.capture_res(idx).map(Sample::Str)
}

pub(super) fn status<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.status().map(|s| Sample::Int(i64::from(s)))
}

/// `Host` header, first occurrence, OWS trimmed.
fn host_header(ctx: &dyn Ctx) -> Option<&[u8]> {
    fields(ctx, Dir::Req, Some(&b"host"[..]))
        .next()
        .map(|(_, v)| trim_ows(v))
}

/// `base`: `Host` header value followed by the path (no query). Needs a `Host` header.
/// Absolute-form authorities are ignored, as the doc says `base` uses the Host header.
pub(super) fn base<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    let host = host_header(ctx)?;
    let origin = origin_form(ctx.url()?)?;
    let (path, _) = split_query(&origin);
    let mut out = Vec::with_capacity(host.len() + path.len());
    out.extend_from_slice(host);
    out.extend_from_slice(path);
    Some(Sample::Str(Cow::Owned(out)))
}

/// `baseq`: `Host` header value followed by the path with the query. Needs a `Host` header.
pub(super) fn baseq<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    let host = host_header(ctx)?;
    let origin = origin_form(ctx.url()?)?;
    let mut out = Vec::with_capacity(host.len() + origin.len());
    out.extend_from_slice(host);
    out.extend_from_slice(&origin);
    Some(Sample::Str(Cow::Owned(out)))
}

/// 32-bit hash behind `base32`; `base32+src` appends the source address to it.
pub(super) fn base32_hash(ctx: &dyn Ctx) -> Option<u32> {
    let host = host_header(ctx)?;
    let origin = origin_form(ctx.url()?)?;
    let (path, _) = split_query(&origin);
    Some(sdbm_avalanche([host, path]))
}

/// `base32`: 32-bit hash of `base` (see `hash.rs`).
pub(super) fn base32<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Int(i64::from(base32_hash(ctx)?)))
}

/// 32-bit hash behind `url32`; `url32+src` appends the source address to it.
pub(super) fn url32_hash(ctx: &dyn Ctx) -> Option<u32> {
    let host = host_header(ctx)?;
    let url = ctx.url()?;
    Some(sdbm_avalanche([host, url]))
}

/// `url32`: 32-bit hash of the Host header followed by the whole request target.
pub(super) fn url32<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Int(i64::from(url32_hash(ctx)?)))
}

/// Host of an absolute-form target as an address, with whether it was bracketed.
fn address_host(auth: &[u8]) -> Option<(IpAddr, Option<&[u8]>)> {
    let (host, port) = split_host_port(auth)?;
    let text = std::str::from_utf8(host).ok()?;
    let ip = if auth.starts_with(b"[") {
        IpAddr::V6(text.parse::<Ipv6Addr>().ok()?)
    } else {
        IpAddr::V4(text.parse::<Ipv4Addr>().ok()?)
    };
    Some((ip, port))
}

/// `url_ip`: the authority's host when it is an address (no name resolution).
pub(super) fn url_ip<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    let (ip, _) = address_host(authority(ctx.url()?)?)?;
    Some(Sample::Ip(ip))
}

/// `url_port`: port of the authority, 80 when absent. Fails for a host name, as `url_ip`.
pub(super) fn url_port<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    let (_, port) = address_host(authority(ctx.url()?)?)?;
    let port = match port {
        None => 80,
        Some(text) => std::str::from_utf8(text).ok()?.parse::<u16>().ok()?,
    };
    Some(Sample::Int(i64::from(port)))
}

// --- Query parameters -----------------------------------------------------------------

/// `url_param([name[,delim[,i]]])`: first matching parameter of the URL, undecoded.
///
/// A parameter starts after `?` or after the delimiter (default `&`) and ends before `&`,
/// `;` or the delimiter, so `;` is a separator only when it is also the delimiter. A
/// parameter without `=` has an empty value. Empty segments are skipped.
fn url_param_values<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<impl Iterator<Item = &'c [u8]>> {
    let url = ctx.url()?;
    let name = str_at(args, 0)?;
    let delim = match args.get(1) {
        None => b'&',
        Some(Arg::Str(d)) => *d.as_bytes().first()?,
        Some(_) => return None,
    };
    let ci = match str_at(args, 2)? {
        None => false,
        Some("i") => true,
        Some(_) => return None,
    };
    // Locate the parameter list once: after the first `?` for standard query strings, or
    // after the first `?` or custom delimiter (e.g. `;` in `/foo;JSESSIONID=abc`).
    let start = if delim == b'&' || delim == b'?' {
        url.iter().position(|&b| b == b'?')?
    } else {
        url.iter().position(|&b| b == b'?' || b == delim)?
    };
    let sep = if delim == b'?' { b'&' } else { delim };
    let list = params(&url[start + 1..], sep, |b| b == b'&' || b == b';').map(name_value);
    Some(list.filter(move |(key, _)| name_matches(key, name, ci)).map(|(_, value)| value))
}

pub(super) fn url_param<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    borrowed(url_param_values(ctx, args)?.next()?)
}

pub(super) fn urlp_val<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    parse_decimal(url_param_values(ctx, args)?.next()?).map(Sample::Int)
}

// --- Body -----------------------------------------------------------------------------

pub(super) fn req_body<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.req_body().map(|b| Sample::Bin(Cow::Borrowed(b)))
}

pub(super) fn req_body_len<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    count_sample(ctx.req_body()?.len())
}

/// `req.body_size`: the advertised `Content-Length` (first header). Without a usable one,
/// the buffered body length (the doc's chunked case) is used.
pub(super) fn req_body_size<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    body_size(ctx, Dir::Req, ctx.req_body())
}

fn body_size<'c>(ctx: &'c dyn Ctx, dir: Dir, here: Option<&[u8]>) -> Option<Sample<'c>> {
    let advertised = fields(ctx, dir, Some(&b"content-length"[..]))
        .next()
        .and_then(|(_, v)| parse_decimal(trim_ows(v)))
        .filter(|&n| n >= 0);
    match advertised {
        Some(n) => Some(Sample::Int(n)),
        None => count_sample(here?.len()),
    }
}

/// `res.body`: what has come of the body of the response until now.
pub(super) fn res_body<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.res_body().map(|b| Sample::Bin(Cow::Borrowed(b)))
}

pub(super) fn res_body_len<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    count_sample(ctx.res_body()?.len())
}

/// `res.body_size`: like [`req_body_size`].
pub(super) fn res_body_size<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    body_size(ctx, Dir::Res, ctx.res_body())
}

/// `req.body_param([name[,i]])`: first matching field of a form-encoded body, undecoded.
/// Fields are separated by `&` only.
pub(super) fn req_body_param<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    borrowed(body_param_values(ctx, args)?.next()?)
}

fn body_param_values<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<impl Iterator<Item = &'c [u8]>> {
    let body = ctx.req_body()?;
    let name = str_at(args, 0)?;
    let ci = match str_at(args, 1)? {
        None => false,
        Some("i") => true,
        Some(_) => return None,
    };
    let list = params(body, b'&', |_| false).map(name_value);
    Some(list.filter(move |(key, _)| name_matches(key, name, ci)).map(|(_, value)| value))
}

// --- Basic authentication -------------------------------------------------------------

/// The field that has the credentials of the request.
pub(super) fn credentials_field(ctx: &dyn Ctx) -> &'static [u8] {
    let as_proxy = matches!(ctx.fact(crate::fact::Fact::AsProxy), Some(Sample::Bool(true)));
    if as_proxy { b"proxy-authorization" } else { b"authorization" }
}

/// Decoded `user:password` from the first `Authorization` header, when its scheme is
/// `Basic`, its credentials are valid base64 and the decoded text contains a colon.
fn basic_credentials(ctx: &dyn Ctx) -> Option<Vec<u8>> {
    let (_, value) = fields(ctx, Dir::Req, Some(credentials_field(ctx))).next()?;
    let value = trim_ows(value);
    let split = value.iter().position(|&b| b == b' ' || b == b'\t')?;
    if !value[..split].eq_ignore_ascii_case(b"basic") {
        return None;
    }
    let decoded = base64_decode(trim_ows(&value[split..]))?;
    decoded.contains(&b':').then_some(decoded)
}

/// `http_auth(<userlist>)`: true when the Basic credentials are valid in the userlist.
pub(super) fn http_auth<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let list = str_at(args, 0)??;
    Some(Sample::Bool(ctx.http_auth(list).is_some()))
}

/// `http_auth_group(<userlist>)`: as a sample, the authenticated user; in an ACL, each of
/// the user's groups is tried against the patterns (HAProxy matches group names there).
pub(super) fn http_auth_group<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let list = str_at(args, 0)??;
    ctx.http_auth(list)
        .map(|u| Sample::Str(Cow::Borrowed(u.as_bytes())))
}

pub(super) fn http_auth_group_each<'c>(
    ctx: &'c dyn Ctx,
    args: &[Arg],
    f: &mut dyn FnMut(Sample<'c>) -> bool,
) -> bool {
    let Some(Some(list)) = str_at(args, 0) else {
        return false;
    };
    ctx.http_auth_groups(list, &mut |g| f(Sample::Str(Cow::Owned(g.to_vec()))))
}

pub(super) fn http_auth_type<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    basic_credentials(ctx)?;
    Some(Sample::Str(Cow::Borrowed(&b"basic"[..])))
}

pub(super) fn http_auth_user<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    let decoded = basic_credentials(ctx)?;
    let colon = decoded.iter().position(|&b| b == b':')?;
    Some(Sample::Str(Cow::Owned(decoded[..colon].to_vec())))
}

pub(super) fn http_auth_pass<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    let decoded = basic_credentials(ctx)?;
    let colon = decoded.iter().position(|&b| b == b':')?;
    Some(Sample::Str(Cow::Owned(decoded[colon + 1..].to_vec())))
}

// --- Multi-value iteration for ACLs (see `FetchDef::each`) ---

/// Whom the values of a fetch are told, one after the other, until it says that one will do.
type Tell<'f, 'c> = &'f mut dyn FnMut(Sample<'c>) -> bool;

/// Tells `f` the number that a text is. What is no number is passed over.
fn number<'c>(text: &Sample<'c>, f: Tell<'_, 'c>) -> bool {
    text.as_bytes().and_then(parse_decimal).is_some_and(|n| f(Sample::Int(n)))
}

fn texts<'c>(values: Option<impl Iterator<Item = &'c [u8]>>, f: Tell<'_, 'c>) -> bool {
    values.is_some_and(|mut values| values.any(|v| f(Sample::Str(Cow::Borrowed(v)))))
}

pub(super) fn url_param_each<'c>(ctx: &'c dyn Ctx, args: &[Arg], f: Tell<'_, 'c>) -> bool {
    texts(url_param_values(ctx, args), f)
}

pub(super) fn urlp_val_each<'c>(ctx: &'c dyn Ctx, args: &[Arg], f: Tell<'_, 'c>) -> bool {
    url_param_each(ctx, args, &mut |s| number(&s, f))
}

pub(super) fn req_body_param_each<'c>(ctx: &'c dyn Ctx, args: &[Arg], f: Tell<'_, 'c>) -> bool {
    texts(body_param_values(ctx, args), f)
}

pub(super) fn req_hdr_val_each<'c>(ctx: &'c dyn Ctx, args: &[Arg], f: Tell<'_, 'c>) -> bool {
    each_value(ctx, Dir::Req, args, false, &mut |s| number(&s, f))
}

pub(super) fn res_hdr_val_each<'c>(ctx: &'c dyn Ctx, args: &[Arg], f: Tell<'_, 'c>) -> bool {
    each_value(ctx, Dir::Res, args, false, &mut |s| number(&s, f))
}

pub(super) fn req_cook_val_each<'c>(ctx: &'c dyn Ctx, args: &[Arg], f: Tell<'_, 'c>) -> bool {
    cookie_each_in(ctx, Dir::Req, args, &mut |s| number(&s, f))
}

pub(super) fn res_cook_each<'c>(ctx: &'c dyn Ctx, args: &[Arg], f: Tell<'_, 'c>) -> bool {
    cookie_each_in(ctx, Dir::Res, args, f)
}

pub(super) fn res_cook_val_each<'c>(ctx: &'c dyn Ctx, args: &[Arg], f: Tell<'_, 'c>) -> bool {
    cookie_each_in(ctx, Dir::Res, args, &mut |s| number(&s, f))
}

/// Every comma part (`hdr`) or line (`fhdr`) of `name`; with an explicit occurrence only
/// that one value, as for a sample.
fn each_value<'c>(
    ctx: &'c dyn Ctx,
    dir: Dir,
    args: &[Arg],
    whole_lines: bool,
    f: &mut dyn FnMut(Sample<'c>) -> bool,
) -> bool {
    if args.len() >= 2 {
        let one = if whole_lines {
            line_value(ctx, dir, args)
        } else {
            comma_part(ctx, dir, args)
        };
        return one.is_some_and(f);
    }
    let Some(Some(name)) = str_at(args, 0) else {
        return false;
    };
    if whole_lines {
        fields(ctx, dir, Some(name.as_bytes()))
            .any(|(_, v)| f(Sample::Str(Cow::Borrowed(trim_ows(v)))))
    } else {
        parts(ctx, dir, Some(name.as_bytes())).any(|v| f(Sample::Str(Cow::Borrowed(v))))
    }
}

pub(super) fn req_hdr_each<'c>(
    ctx: &'c dyn Ctx,
    args: &[Arg],
    f: &mut dyn FnMut(Sample<'c>) -> bool,
) -> bool {
    each_value(ctx, Dir::Req, args, false, f)
}

pub(super) fn req_fhdr_each<'c>(
    ctx: &'c dyn Ctx,
    args: &[Arg],
    f: &mut dyn FnMut(Sample<'c>) -> bool,
) -> bool {
    each_value(ctx, Dir::Req, args, true, f)
}

pub(super) fn res_fhdr_each<'c>(
    ctx: &'c dyn Ctx,
    args: &[Arg],
    f: &mut dyn FnMut(Sample<'c>) -> bool,
) -> bool {
    each_value(ctx, Dir::Res, args, true, f)
}

pub(super) fn res_hdr_each<'c>(
    ctx: &'c dyn Ctx,
    args: &[Arg],
    f: &mut dyn FnMut(Sample<'c>) -> bool,
) -> bool {
    each_value(ctx, Dir::Res, args, false, f)
}

/// Every cookie of `dir` with that name (all of them without a name).
fn cookie_each_in<'c>(
    ctx: &'c dyn Ctx,
    dir: Dir,
    args: &[Arg],
    f: &mut dyn FnMut(Sample<'c>) -> bool,
) -> bool {
    let Some(name) = str_at(args, 0) else {
        return false;
    };
    cookie_pairs(ctx, dir)
        .filter(|&(k, _)| name.is_none_or(|n| k == n.as_bytes()))
        .any(|(_, v)| f(Sample::Str(Cow::Borrowed(v))))
}

pub(super) fn req_cook_each<'c>(
    ctx: &'c dyn Ctx,
    args: &[Arg],
    f: &mut dyn FnMut(Sample<'c>) -> bool,
) -> bool {
    cookie_each_in(ctx, Dir::Req, args, f)
}

/// Which side `cookie` reads: HAProxy picks it by the rule's direction. Only a response has
/// a status, so the status decides.
fn cookie_side(ctx: &dyn Ctx) -> Dir {
    if ctx.status().is_some() {
        Dir::Res
    } else {
        Dir::Req
    }
}

/// `cookie([name])`: the request cookie in request rules, the response one in response rules.
pub(super) fn cookie<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    cookie_text(ctx, cookie_side(ctx), args)
}

pub(super) fn cookie_each<'c>(
    ctx: &'c dyn Ctx,
    args: &[Arg],
    f: &mut dyn FnMut(Sample<'c>) -> bool,
) -> bool {
    cookie_each_in(ctx, cookie_side(ctx), args, f)
}
