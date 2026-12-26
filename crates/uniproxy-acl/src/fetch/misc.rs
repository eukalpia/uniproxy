//! Constants (7.3.2 `bool`, `int`, `str`, ...), variables, time, random numbers, UUIDs,
//! process and environment fetches.
//!
//! Random numbers are NOT cryptographic. `rand` and `uuid` use SplitMix64 over a
//! per-process seed (wall clock and pid) and a shared atomic call counter, so each call
//! gets a distinct value, but the stream is predictable to anyone who knows the seed.
//! Never use these values as secrets, session ids or nonces that must be unguessable.

use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::ctx::Ctx;
use crate::sample::{Arg, Sample};

pub(super) fn always_true<'c>(_ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Bool(true))
}

pub(super) fn always_false<'c>(_ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Bool(false))
}

/// `wait_end`: nothing more is waited for. No value until then, so that a rule with it waits.
pub(super) fn wait_end<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    (!ctx.payload_may_change()).then_some(Sample::Bool(true))
}

fn str_arg(args: &[Arg]) -> Option<&str> {
    match args {
        [Arg::Str(s), ..] => Some(s.as_str()),
        _ => None,
    }
}

pub(super) fn int<'c>(_ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    match args {
        [Arg::Int(v)] => Some(Sample::Int(*v)),
        _ => None,
    }
}

pub(super) fn str_const<'c>(_ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    str_arg(args).map(|s| Sample::Str(s.as_bytes().to_vec().into()))
}

pub(super) fn bool_const<'c>(_ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    match str_arg(args)? {
        "true" | "1" => Some(Sample::Bool(true)),
        "false" | "0" => Some(Sample::Bool(false)),
        _ => None,
    }
}

pub(super) fn ipv4<'c>(_ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    str_arg(args)?
        .parse::<Ipv4Addr>()
        .ok()
        .map(|a| Sample::Ip(a.into()))
}

pub(super) fn ipv6<'c>(_ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    str_arg(args)?
        .parse::<Ipv6Addr>()
        .ok()
        .map(|a| Sample::Ip(a.into()))
}

/// Decodes hexadecimal text (even length, `[0-9a-fA-F]`) into bytes.
pub(super) fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let digits = text.as_bytes();
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    digits
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16)?;
            let lo = (pair[1] as char).to_digit(16)?;
            u8::try_from(hi * 16 + lo).ok()
        })
        .collect()
}

pub(super) fn bin<'c>(_ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    hex_decode(str_arg(args)?).map(|bytes| Sample::Bin(bytes.into()))
}

/// `meth(m)`: the method name as a string (this crate has no separate method type).
pub(super) fn meth<'c>(_ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    str_arg(args).map(|s| Sample::Str(s.as_bytes().to_vec().into()))
}

/// `var(name[,default])`. A stored value always wins over the default; the default is
/// returned as a string.
pub(super) fn var<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let name = str_arg(args)?;
    match ctx.var(name) {
        Some(sample) => Some(sample),
        None => match args.get(1) {
            Some(Arg::Str(default)) => Some(Sample::Str(default.as_bytes().to_vec().into())),
            _ => None,
        },
    }
}

fn now() -> Option<std::time::Duration> {
    SystemTime::now().duration_since(UNIX_EPOCH).ok()
}

/// `date([offset[,unit]])`: wall-clock epoch time in `s` (default), `ms` or `us`, plus the
/// offset. Overflow gives `None`. Uses `SystemTime::now()`, because `Ctx` has no clock.
pub(super) fn date<'c>(_ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let offset = match args.first() {
        None => 0,
        Some(Arg::Int(o)) => *o,
        Some(_) => return None,
    };
    let Sample::Int(base) = super::timer::in_unit(now()?, args.get(1))? else { return None };
    base.checked_add(offset).map(Sample::Int)
}

/// `date_us`: the microsecond part of the current second (0..1_000_000).
pub(super) fn date_us<'c>(_ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    now().map(|d| Sample::Int(i64::from(d.subsec_micros())))
}

static SEED: OnceLock<u64> = OnceLock::new();
static CALLS: AtomicU64 = AtomicU64::new(0);

fn splitmix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Next value of the process-wide generator. Lock-free; every call takes a fresh counter
/// value, so concurrent callers never see the same output.
fn next_u64() -> u64 {
    const GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;
    let seed = *SEED.get_or_init(|| {
        let nanos = now().map_or(0, |d| d.as_nanos() as u64);
        nanos ^ (u64::from(std::process::id()) << 32)
    });
    let call = CALLS.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    splitmix64(seed.wrapping_add(call.wrapping_mul(GAMMA)))
}

/// `rand([range])`: integer in `0..range`, default range `2^32`. Non-cryptographic.
pub(super) fn rand<'c>(_ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let range = match args.first() {
        None => 1u64 << 32,
        Some(Arg::Int(r)) if *r > 0 => *r as u64,
        Some(_) => return None,
    };
    // Multiply-high maps the 64-bit draw onto 0..range without a modulo bias step.
    let value = (u128::from(next_u64()) * u128::from(range)) >> 64;
    i64::try_from(value).ok().map(Sample::Int)
}

/// `uuid([version])`: RFC 9562 UUID text, versions 4 (default) and 7, lowercase.
pub(super) fn uuid<'c>(_ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let version = match args.first() {
        None => 4,
        Some(Arg::Int(v)) if *v == 4 || *v == 7 => *v,
        Some(_) => return None,
    };
    Some(Sample::Str(uuid_text(version as u8)?.into_bytes().into()))
}

/// A UUID version 7 (time-ordered, RFC 9562) as text, for the identifier of a process.
pub fn uuid_v7() -> Option<String> {
    uuid_text(7)
}

/// Random bytes of the system, which nobody can guess from others that they have seen: an identifier may
/// open something (a session, a cart). They come for several at once, so that few cost a system call.
fn random_bytes() -> [u8; 16] {
    use ring::rand::{SecureRandom, SystemRandom};
    use std::cell::RefCell;
    thread_local! {
        /// Those that are left are at the front.
        static READY: RefCell<([u8; 256], usize)> = const { RefCell::new(([0; 256], 0)) };
    }
    READY.with_borrow_mut(|(ready, left)| {
        if *left == 0 && SystemRandom::new().fill(ready).is_ok() {
            *left = ready.len();
        }
        let mut b = [0u8; 16];
        match left.checked_sub(b.len()) {
            Some(rest) => {
                b.copy_from_slice(&ready[rest..*left]);
                ready[rest..*left].fill(0);
                *left = rest;
            }
            // (The system has none, which does not happen: unique still.)
            None => {
                b[..8].copy_from_slice(&next_u64().to_be_bytes());
                b[8..].copy_from_slice(&next_u64().to_be_bytes());
            }
        }
        b
    })
}

fn uuid_text(version: u8) -> Option<String> {
    let mut b = random_bytes();
    if version == 7 {
        let millis = now()?.as_millis() as u64;
        b[..6].copy_from_slice(&millis.to_be_bytes()[2..]);
        b[6] = 0x70 | (b[6] & 0x0f);
    } else {
        b[6] = 0x40 | (b[6] & 0x0f);
    }
    b[8] = 0x80 | (b[8] & 0x3f);

    let mut text = String::with_capacity(36);
    for (i, byte) in b.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            text.push('-');
        }
        let _ = write!(text, "{byte:02x}");
    }
    Some(text)
}

pub(super) fn pid<'c>(_ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Int(i64::from(std::process::id())))
}

/// `env(name)`: read at call time (HAProxy samples the environment at process start).
pub(super) fn env<'c>(_ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let name = str_arg(args)?;
    std::env::var_os(name).map(|v| Sample::Str(v.into_encoded_bytes().into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_decoding() {
        assert_eq!(hex_decode("4142").as_deref(), Some(&b"AB"[..]));
        assert_eq!(hex_decode("ff0A").as_deref(), Some(&[0xff, 0x0a][..]));
        assert_eq!(hex_decode("abc"), None);
        assert_eq!(hex_decode("gg"), None);
        assert_eq!(hex_decode(""), Some(Vec::new()));
    }
}
