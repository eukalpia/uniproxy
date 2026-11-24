//! Helpers shared by the `fetch_*` integration tests.
#![allow(dead_code)]

use std::borrow::Cow;

use uniproxy_acl::ctx::{Ctx, TestCtx};
use uniproxy_acl::fetch::{self, FetchDef};
use uniproxy_acl::sample::{Arg, Sample};

pub fn def(name: &str) -> &'static FetchDef {
    fetch::lookup(name).unwrap_or_else(|| panic!("fetch `{name}` is not in the table"))
}

/// Runs fetch `name` with `args` against `ctx`.
pub fn run<'c>(name: &str, ctx: &'c TestCtx, args: &[Arg]) -> Option<Sample<'c>> {
    let c: &'c dyn Ctx = ctx;
    (def(name).f)(c, args)
}

pub fn s(v: &str) -> Arg {
    Arg::Str(v.to_string())
}

pub fn i(v: i64) -> Arg {
    Arg::Int(v)
}

/// Bytes of a `Str` or `Bin` sample, as text.
pub fn text(sample: Option<Sample<'_>>) -> Option<String> {
    match sample? {
        Sample::Str(c) | Sample::Bin(c) => Some(String::from_utf8_lossy(&c).into_owned()),
        other => panic!("expected string sample, got {other:?}"),
    }
}

pub fn int(sample: Option<Sample<'_>>) -> Option<i64> {
    match sample? {
        Sample::Int(v) => Some(v),
        other => panic!("expected integer sample, got {other:?}"),
    }
}

pub fn boolean(sample: Option<Sample<'_>>) -> Option<bool> {
    match sample? {
        Sample::Bool(v) => Some(v),
        other => panic!("expected boolean sample, got {other:?}"),
    }
}

pub fn owned(v: &str) -> Cow<'static, [u8]> {
    Cow::Owned(v.as_bytes().to_vec())
}
