//! `fc_pp_tlv`: the fields of the PROXY header that the client sent first.

use crate::ctx::Ctx;
use crate::fact::Fact;
use crate::sample::{Arg, Sample};

/// The names that `fc_pp_tlv` takes besides the numbers.
const NAMES: &[(&str, u8)] = &[
    ("ALPN", 0x01),
    ("AUTHORITY", 0x02),
    ("CRC32C", 0x03),
    ("CRC32", 0x03),
    ("NOOP", 0x04),
    ("UNIQUE_ID", 0x05),
    ("SSL", 0x20),
    ("SSL_VERSION", 0x21),
    ("SSL_CN", 0x22),
    ("SSL_CIPHER", 0x23),
    ("SSL_SIG_ALG", 0x24),
    ("SSL_KEY_ALG", 0x25),
    ("NETNS", 0x30),
];

/// The type that an argument names: `0x20`, `32` or `SSL`.
pub(super) fn type_of(arg: &str) -> Option<u8> {
    let number = match arg.strip_prefix("0x").or_else(|| arg.strip_prefix("0X")) {
        Some(hex) => u8::from_str_radix(hex, 16),
        None => arg.parse(),
    };
    number.ok().or_else(|| NAMES.iter().find(|(name, _)| *name == arg).map(|(_, kind)| *kind))
}

pub(super) fn fc_pp_tlv<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let kind = match args.first()? {
        Arg::Str(s) => type_of(s)?,
        Arg::Int(n) => u8::try_from(*n).ok()?,
        _ => return None,
    };
    ctx.fact(Fact::Announced(kind))
}
