//! Integer converters: arithmetic, bit operators, boolean tests, `iif` and `hdng_rej_name`.

use std::borrow::Cow;

use super::{Prepared, Scratch, int_of, int_operand, int_out, literal_arg, str_out};

use crate::cast::cast;
use crate::ctx::Ctx;
use crate::sample::{Kind, Sample};

// ---------------------------------------------------------------------------------------------
// Integer converters.
// ---------------------------------------------------------------------------------------------

pub(super) fn c_add<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    int_out(int_of(s)?.wrapping_add(int_operand(p, 0, c)?))
}

pub(super) fn c_sub<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    int_out(int_of(s)?.wrapping_sub(int_operand(p, 0, c)?))
}

pub(super) fn c_mul<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    int_out(int_of(s)?.wrapping_mul(int_operand(p, 0, c)?))
}

pub(super) fn c_div<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let v = int_of(s)?;
    let d = int_operand(p, 0, c)?;
    // Division by zero yields the largest value, as documented.
    int_out(if d == 0 { i64::MAX } else { v.wrapping_div(d) })
}

pub(super) fn c_mod<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let v = int_of(s)?;
    let d = int_operand(p, 0, c)?;
    int_out(if d == 0 { 0 } else { v.wrapping_rem(d) })
}

pub(super) fn c_and<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    int_out(int_of(s)? & int_operand(p, 0, c)?)
}

pub(super) fn c_or<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    int_out(int_of(s)? | int_operand(p, 0, c)?)
}

pub(super) fn c_xor<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    int_out(int_of(s)? ^ int_operand(p, 0, c)?)
}

pub(super) fn c_neg<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    int_out(int_of(s)?.wrapping_neg())
}

pub(super) fn c_cpl<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    int_out(!int_of(s)?)
}

pub(super) fn c_htonl<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let v = int_of(s)?;
    int_out(i64::from((v as u32).swap_bytes()))
}

pub(super) fn bool_out(b: bool) -> Option<Sample<'static>> {
    Some(Sample::Bool(b))
}

pub(super) fn c_bool<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    bool_out(int_of(s)? != 0)
}

pub(super) fn c_odd<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    bool_out(int_of(s)? & 1 == 1)
}

pub(super) fn c_even<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    bool_out(int_of(s)? & 1 == 0)
}

pub(super) fn c_not<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    bool_out(int_of(s)? == 0)
}

/// The reject rules of the HTTP hardening keywords (src/http.c, http_hardening_kws), with their
/// flag bits (include/haproxy/http-t.h). `HTTP_HRD_ALL_REJECT` is the union of these bits.
const HDNG_REJECT: [(u32, &str); 11] = [
    (0x0001, "reject-duplicate-host-header"),
    (0x0002, "reject-lowercase-method"),
    (0x0004, "reject-underscore-in-header-name"),
    (0x0008, "reject-underscore-in-trailer-name"),
    (0x0200, "reject-header-trailer-folding"),
    (0x0400, "reject-ctl-in-header-trailer"),
    (0x0800, "reject-content-length-with-te"),
    (0x1000, "reject-content-length-leading-zero"),
    (0x2000, "reject-duplicate-content-length"),
    (0x4000, "reject-forbidden-payload"),
    (0x8000, "reject-out-of-range-status"),
];

/// `hdng_rej_name`: the name of the lowest reject rule in the hardening flags given as an integer
/// (sample.c's `sample_conv_hdng_rej_name`). No reject rule, no value.
pub(super) fn c_hdng_rej_name<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    // The flags are a 32-bit mask of the integer.
    let mask = (int_of(s)? as u32) & HDNG_REJECT.iter().fold(0, |m, (bit, _)| m | bit);
    let lowest = mask.isolate_lowest_one();
    let (_, name) = HDNG_REJECT.iter().find(|(bit, _)| *bit == lowest)?;
    Some(Sample::Str(Cow::Borrowed(name.as_bytes())))
}

pub(super) fn c_iif<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let truthy = match s {
        Sample::Bool(b) => b,
        other => matches!(cast(other, Kind::Bool), Some(Sample::Bool(true))),
    };
    let arg = if truthy { 0 } else { 1 };
    str_out(literal_arg(p, arg)?.into_bytes())
}
