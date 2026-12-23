//! Captured request line (7.3.6): `capture.req.method`, `capture.req.uri`, `capture.req.ver`.
//! The context holds the request line as received, which is what HAProxy captures.

use std::borrow::Cow;

use crate::ctx::Ctx;
use crate::sample::{Arg, Sample};

pub(super) fn capture_req_method<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Str(Cow::Borrowed(ctx.method()?)))
}

pub(super) fn capture_req_uri<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Str(Cow::Borrowed(ctx.url()?)))
}

/// `HTTP/` followed by the request version, as HAProxy writes it.
pub(super) fn capture_req_ver<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    let version = ctx.http_version()?;
    let mut out = b"HTTP/".to_vec();
    out.extend_from_slice(version);
    Some(Sample::Str(Cow::Owned(out)))
}
