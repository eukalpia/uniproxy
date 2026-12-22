//! Time converters: utime, ltime and their millisecond and microsecond forms, http_date, date.

use uniproxy_time::{Format, Zone};

use super::{Data, PrepEnv, Prepared, Scratch, bytes_of, int_of, int_operand, int_out, literal_arg, str_out};

use crate::ctx::Ctx;
use crate::sample::{Arg, Sample};

/// Splits an input count in `unit` (1 for seconds, 1000 for ms, 1e6 for us) into seconds and
/// the nanoseconds part.
fn split_units(total: i64, per_second: i64) -> (i64, u32) {
    let secs = total.div_euclid(per_second);
    let rem = total.rem_euclid(per_second);
    let nanos = rem * (1_000_000_000 / per_second);
    (secs, u32::try_from(nanos).unwrap_or(0))
}

fn time_conv<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, per_second: i64, local: bool) -> Option<Sample<'s>> {
    let v = int_of(s)?;
    let Data::Time(fmt) = &p.data else { return None };
    let offset = match p.args.get(1) {
        Some(_) => int_operand(p, 1, c)?,
        None => 0,
    };
    let (secs, nanos) = split_units(v.checked_add(offset)?, per_second);
    let mut out = String::new();
    if local {
        let (offset, name) = uniproxy_io::local_zone(secs);
        fmt.render(secs, nanos, Zone { offset, name: &name }, &mut out);
    } else {
        fmt.render(secs, nanos, Zone::UTC, &mut out);
    }
    str_out(out.into_bytes())
}

pub(super) fn prep_time(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    match args.first() {
        Some(Arg::Str(f)) => Format::new(f).map(Data::Time).map_err(|e| format!("invalid strftime format '{f}': {e}")),
        _ => Err("expects a strftime format string".into()),
    }
}

pub(super) fn c_utime<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    time_conv(s, p, c, 1, false)
}
pub(super) fn c_ltime<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    time_conv(s, p, c, 1, true)
}
pub(super) fn c_ms_utime<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    time_conv(s, p, c, 1_000, false)
}
pub(super) fn c_ms_ltime<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    time_conv(s, p, c, 1_000, true)
}
pub(super) fn c_us_utime<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    time_conv(s, p, c, 1_000_000, false)
}
pub(super) fn c_us_ltime<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    time_conv(s, p, c, 1_000_000, true)
}

pub(super) fn c_http_date<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let v = int_of(s)?;
    let offset = match p.args.first() {
        Some(_) => int_operand(p, 0, c)?,
        None => 0,
    };
    let per_second = match p.args.get(1) {
        None => 1,
        Some(_) => match literal_arg(p, 1)?.as_str() {
            "s" => 1,
            "ms" => 1_000,
            "us" => 1_000_000,
            _ => return None,
        },
    };
    let (secs, _) = split_units(v.checked_add(offset)?, per_second);
    str_out(uniproxy_time::http_date(secs).into_bytes())
}

pub(super) fn prep_http_date(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    if let Some(Arg::Str(u)) = args.get(1)
        && !matches!(u.as_str(), "s" | "ms" | "us")
    {
        return Err(format!("unit '{u}' must be s, ms or us"));
    }
    Ok(Data::None)
}

pub(super) fn c_date<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    int_out(uniproxy_time::parse_http_date(&bytes_of(s)?)?)
}
