//! `curve2name` (configuration.txt 7.3.1): the name of a TLS group in the IANA, ANSI X9.62 or NIST
//! convention. The table is HAProxy's (`curves_list` in ssl_utils.c). Names are matched
//! case-insensitively, and an alias resolves to the first row of its group.

use std::borrow::Cow;

use super::{Data, PrepEnv, Prepared, Scratch, arg_literal};
use crate::ctx::Ctx;
use crate::sample::{Arg, Sample};

/// The naming convention the output uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Iana,
    Ansi,
    Nist,
}

/// One row: the group identifier, then its ANSI, IANA and NIST names. A group can have
/// several rows (aliases); the first one is the canonical name.
type Row = (u16, Option<&'static str>, Option<&'static str>, Option<&'static str>);

static CURVES: &[Row] = &[
    (1, None, Some("sect163k1"), Some("K-163")),
    (2, None, Some("sect163r1"), None),
    (3, None, Some("sect163r2"), Some("B-163")),
    (4, None, Some("sect193r1"), None),
    (5, None, Some("sect193r2"), None),
    (6, None, Some("sect233k1"), Some("K-233")),
    (7, None, Some("sect233r1"), Some("B-233")),
    (8, None, Some("sect239k1"), None),
    (9, None, Some("sect283k1"), Some("K-283")),
    (10, None, Some("sect283r1"), Some("B-283")),
    (11, None, Some("sect409k1"), Some("K-409")),
    (12, None, Some("sect409r1"), Some("B-409")),
    (13, None, Some("sect571k1"), Some("K-571")),
    (14, None, Some("sect571r1"), Some("B-571")),
    (15, None, Some("secp160k1"), None),
    (16, None, Some("secp160r1"), None),
    (17, None, Some("secp160r2"), None),
    (18, None, Some("secp192k1"), None),
    (19, Some("prime192v1"), Some("secp192r1"), Some("P-192")),
    (20, None, Some("secp224k1"), None),
    (21, None, Some("secp224r1"), Some("P-224")),
    (22, None, Some("secp256k1"), None),
    (23, Some("prime256v1"), Some("secp256r1"), Some("P-256")),
    (24, None, Some("secp384r1"), Some("P-384")),
    (25, None, Some("secp521r1"), Some("P-521")),
    (26, None, Some("brainpoolP256r1"), None),
    (27, None, Some("brainpoolP384r1"), None),
    (28, None, Some("brainpoolP512r1"), None),
    (29, None, Some("x25519"), None),
    (30, None, Some("x448"), None),
    (31, None, Some("brainpoolP256r1tls13"), None),
    (32, None, Some("brainpoolP384r1tls13"), None),
    (33, None, Some("brainpoolP512r1tls13"), None),
    (34, None, Some("GC256A"), None),
    (35, None, Some("GC256B"), None),
    (36, None, Some("GC256C"), None),
    (37, None, Some("GC256D"), None),
    (38, None, Some("GC512A"), None),
    (39, None, Some("GC512B"), None),
    (40, None, Some("GC512C"), None),
    (41, None, Some("curveSM2"), None),
    (256, None, Some("ffdhe2048"), None),
    (257, None, Some("ffdhe3072"), None),
    (258, None, Some("ffdhe4096"), None),
    (259, None, Some("ffdhe6144"), None),
    (260, None, Some("ffdhe8192"), None),
    (512, None, Some("MLKEM512"), None),
    (513, None, Some("MLKEM768"), None),
    (514, None, Some("MLKEM1024"), None),
    (4585, None, Some("SecP256r1MLKEM512"), None),
    (4586, None, Some("MLKEM512X25519"), None),
    (4587, None, Some("SecP256r1MLKEM768"), None),
    (4588, None, Some("X25519MLKEM768"), None),
    (4589, None, Some("SecP384r1MLKEM1024"), None),
    (4590, None, Some("curveSM2MLKEM768"), None),
    (25497, None, Some("X25519Kyber768Draft00"), None),
    (25498, None, Some("SecP256r1Kyber768Draft00"), None),
    (0xFF01, None, Some("arbitrary_explicit_prime_curves"), None),
    (0xFF02, None, Some("arbitrary_explicit_char2_curves"), None),
    (29, None, Some("ecdh_x25519"), None),
    (30, None, Some("ecdh_x448"), None),
];

pub(super) fn prep_curve2name(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    let format = match arg_literal(args, 0).as_deref() {
        Some(f) if f.eq_ignore_ascii_case("iana") => Format::Iana,
        Some(f) if f.eq_ignore_ascii_case("ansi") => Format::Ansi,
        Some(f) if f.eq_ignore_ascii_case("nist") => Format::Nist,
        _ => return Err("curve2name: формат должен быть iana, ansi или nist".into()),
    };
    Ok(Data::Curve(format))
}

/// The canonical row of the group that `row` belongs to.
fn canonical(id: u16) -> Option<&'static Row> {
    CURVES.iter().find(|r| r.0 == id)
}

fn name_of(row: &Row, format: Format) -> Option<&'static str> {
    match format {
        Format::Iana => row.2,
        Format::Ansi => row.1,
        Format::Nist => row.3,
    }
}

/// Converts a group identifier or name. An unknown input is returned unchanged, and an
/// identifier is returned as its decimal text, as HAProxy does.
pub(super) fn c_curve2name<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Curve(format) = p.data else { return None };
    match s {
        Sample::Int(v) => {
            let row = u16::try_from(v).ok().and_then(|id| CURVES.iter().find(|r| r.0 == id));
            let name = row.and_then(|r| canonical(r.0).and_then(|c| name_of(c, format)));
            match name {
                Some(name) => Some(Sample::Str(Cow::Borrowed(name.as_bytes()))),
                None => Some(Sample::Str(Cow::Owned(v.to_string().into_bytes()))),
            }
        }
        Sample::Str(ref text) => {
            let row = CURVES.iter().find(|r| {
                [r.1, r.2, r.3].into_iter().flatten().any(|n| n.as_bytes().eq_ignore_ascii_case(text))
            });
            let name = row.and_then(|r| canonical(r.0).and_then(|c| name_of(c, format)));
            match name {
                Some(name) => Some(Sample::Str(Cow::Borrowed(name.as_bytes()))),
                None => Some(s),
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_row_of_a_group_is_its_canonical_name() {
        // Group 23 (P-256) and the alias of group 29 (x25519) resolve to their first row.
        let p23 = canonical(23).unwrap();
        assert_eq!(name_of(p23, Format::Iana), Some("secp256r1"));
        assert_eq!(name_of(p23, Format::Ansi), Some("prime256v1"));
        assert_eq!(name_of(p23, Format::Nist), Some("P-256"));
        assert_eq!(name_of(canonical(29).unwrap(), Format::Iana), Some("x25519"));
    }
}
