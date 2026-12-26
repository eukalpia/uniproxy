//! `http_auth_bearer([header])` (7.3.6): the token of a `Bearer` credential. The scheme is
//! compared without case; the token is not checked.

use std::borrow::Cow;

use crate::ctx::Ctx;
use crate::sample::{Arg, Sample};

use super::parse::{Dir, fields, trim_ows};

/// `Authorization` unless another header name is given.
pub(super) fn http_auth_bearer<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let name = match args.first() {
        None => super::http::credentials_field(ctx),
        Some(Arg::Str(s)) => s.as_bytes(),
        Some(_) => return None,
    };
    let (_, value) = fields(ctx, Dir::Req, Some(name)).next()?;
    let value = trim_ows(value);
    // The scheme ends at the first space; other spaces before the token are skipped.
    let space = value.iter().position(|&b| b == b' ')?;
    if !value[..space].eq_ignore_ascii_case(b"bearer") {
        return None;
    }
    let token = trim_ows(&value[space..]);
    (!token.is_empty()).then_some(Sample::Str(Cow::Borrowed(token)))
}
