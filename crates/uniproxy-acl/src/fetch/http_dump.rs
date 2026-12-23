//! Whole header blocks (7.3.6): `req.hdrs` and `res.hdrs` as text, `req.hdrs_bin` and
//! `res.hdrs_bin` in the SPOE length-prefixed form. Built only when the fetch is used.

use std::borrow::Cow;

use crate::ctx::Ctx;
use crate::sample::{Arg, Sample};

use super::parse::{Dir, trim_ows};

/// Appends `i` as an SPOE varint: one byte below 240, otherwise a continuation form.
fn push_varint(out: &mut Vec<u8>, i: usize) {
    let mut i = i as u64;
    if i < 240 {
        out.push(i as u8);
        return;
    }
    out.push((i as u8) | 240);
    i = (i - 240) >> 4;
    while i >= 128 {
        out.push((i as u8) | 128);
        i = (i - 128) >> 7;
    }
    out.push(i as u8);
}

/// `name: value` lines, then the empty line that ends the block.
fn text_block(ctx: &dyn Ctx, dir: Dir) -> Sample<'static> {
    let mut out = Vec::new();
    for i in 0..dir.count(ctx) {
        if let Some((name, value)) = dir.get(ctx, i) {
            out.extend_from_slice(name);
            out.extend_from_slice(b": ");
            out.extend_from_slice(trim_ows(value));
            out.extend_from_slice(b"\r\n");
        }
    }
    out.extend_from_slice(b"\r\n");
    Sample::Str(Cow::Owned(out))
}

/// Length-prefixed name and value per header, then two zero lengths.
fn binary_block(ctx: &dyn Ctx, dir: Dir) -> Sample<'static> {
    let mut out = Vec::new();
    for i in 0..dir.count(ctx) {
        if let Some((name, value)) = dir.get(ctx, i) {
            let value = trim_ows(value);
            push_varint(&mut out, name.len());
            out.extend_from_slice(name);
            push_varint(&mut out, value.len());
            out.extend_from_slice(value);
        }
    }
    push_varint(&mut out, 0);
    push_varint(&mut out, 0);
    Sample::Bin(Cow::Owned(out))
}

pub(super) fn req_hdrs<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(text_block(ctx, Dir::Req))
}

pub(super) fn req_hdrs_bin<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(binary_block(ctx, Dir::Req))
}

pub(super) fn res_hdrs<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(text_block(ctx, Dir::Res))
}

pub(super) fn res_hdrs_bin<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(binary_block(ctx, Dir::Res))
}
