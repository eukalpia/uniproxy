//! Character translation (`tr`) and control character tests (`has_ctl`).

use std::borrow::Cow;

use super::int::bool_out;
use super::{Data, PrepEnv, Prepared, Scratch, arg_literal, bytes_of};

use crate::ctx::Ctx;
use crate::sample::{Arg, Sample};

// ---------------------------------------------------------------------------------------------
// tr (sample.c, tr_set_next / sample_conv_tr_check / sample_conv_tr) and has_ctl.
// ---------------------------------------------------------------------------------------------

/// A `tr` character class: the C library predicate, applied to ASCII characters.
type TrClass = fn(u8) -> bool;

/// The character classes of `tr`, ASCII only, as the C library's predicates in the C locale.
const TR_CLASSES: [(&str, TrClass); 12] = [
    ("alnum", |c| c.is_ascii_alphanumeric()),
    ("alpha", |c| c.is_ascii_alphabetic()),
    ("blank", |c| c == b' ' || c == b'\t'),
    ("cntrl", |c| c.is_ascii_control()),
    ("digit", |c| c.is_ascii_digit()),
    ("graph", |c| c.is_ascii_graphic()),
    ("lower", |c| c.is_ascii_lowercase()),
    ("print", |c| (0x20..=0x7e).contains(&c)),
    ("punct", |c| c.is_ascii_punctuation()),
    ("space", |c| matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')),
    ("upper", |c| c.is_ascii_uppercase()),
    ("xdigit", |c| c.is_ascii_hexdigit()),
];

/// Reads one possibly escaped character at `*pos`: `\NNN` (octal, up to 3 digits), `\a \b \f \n
/// \r \t \v`, and a backslash before any other character stands for that character.
fn tr_read_char(set: &[u8], pos: &mut usize) -> u8 {
    let mut c = set[*pos];
    *pos += 1;
    if c == b'\\' && *pos < set.len() {
        c = set[*pos];
        *pos += 1;
        if (b'0'..=b'7').contains(&c) {
            let mut v = u32::from(c - b'0');
            let mut digits = 1;
            while digits < 3 && *pos < set.len() && (b'0'..=b'7').contains(&set[*pos]) {
                let next = v * 8 + u32::from(set[*pos] - b'0');
                if next > 255 {
                    break;
                }
                v = next;
                *pos += 1;
                digits += 1;
            }
            return v as u8;
        }
        c = match c {
            b'a' => 0x07,
            b'b' => 0x08,
            b'f' => 0x0c,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'v' => 0x0b,
            other => other,
        };
    }
    c
}

/// The characters of a `tr` set in the order they are walked: ranges (`a-z`) and classes
/// (`[:alpha:]`, ascending) are expanded, and a repeated character appears repeatedly.
fn tr_expand(set: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(set.len());
    let mut pos = 0;
    while pos < set.len() {
        if set.len() - pos >= 4 && set[pos] == b'[' && set[pos + 1] == b':' {
            let close = (pos + 2..set.len().saturating_sub(1)).find(|&p| set[p] == b':' && set[p + 1] == b']');
            if let Some(p) = close {
                let name = &set[pos + 2..p];
                let (_, pred) = TR_CLASSES
                    .iter()
                    .find(|(n, _)| n.as_bytes() == name)
                    .ok_or_else(|| {
                        format!("unknown character class '{}'", String::from_utf8_lossy(&set[pos..p + 2]))
                    })?;
                out.extend((0u8..0x80).filter(|&c| pred(c)));
                pos = p + 2;
                continue;
            }
        }
        let start = pos;
        let c = tr_read_char(set, &mut pos);
        if set.len() - pos >= 2 && set[pos] == b'-' {
            pos += 1;
            let last = tr_read_char(set, &mut pos);
            if last < c {
                return Err(format!(
                    "range '{}' is in reverse order",
                    String::from_utf8_lossy(&set[start..pos])
                ));
            }
            out.extend(c..=last);
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

/// `tr([-flags,]set1[,set2])`: flags `d` (delete set1) and `c` (complement set1), then the sets.
/// Each character of set1 maps to the character at the same position in set2, whose last
/// character repeats; a character listed twice takes its last mapping.
pub(super) fn prep_tr(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    let texts: Vec<String> = (0..args.len()).filter_map(|i| arg_literal(args, i)).collect();
    let mut delete = false;
    let mut complement = false;
    let mut first = 0;
    if let Some(flags) = texts.first().filter(|t| t.len() > 1 && t.starts_with('-')) {
        for ch in flags[1..].chars() {
            match ch {
                'd' => delete = true,
                'c' => complement = true,
                other => {
                    return Err(format!(
                        "invalid flag '{other}' in '{flags}', only 'c' and 'd' are supported \
                         (a set starting with '-' must be written '\\-...')"
                    ));
                }
            }
        }
        first = 1;
    } else if texts.len() == 3 {
        return Err("too many sets, flags must start with '-' (e.g. '-d')".into());
    }
    let set1 = match texts.get(first) {
        Some(t) => tr_expand(t.as_bytes())?,
        None => Vec::new(),
    };
    let set2 = match texts.get(first + 1) {
        Some(t) if !t.is_empty() => Some(tr_expand(t.as_bytes())?),
        _ => None,
    };
    let mut in_set1 = [false; 256];
    for &c in &set1 {
        in_set1[usize::from(c)] = true;
    }
    let mut table = Box::new([0u8; 256]);
    if delete {
        if set2.is_some() {
            return Err("a replacement set is not supported with flag 'd'".into());
        }
        // 1 keeps the character, 0 deletes it.
        for c in 0..256 {
            table[c] = u8::from(!(in_set1[c] ^ complement));
        }
        return Ok(Data::Table { delete: true, table });
    }
    let Some(replacement) = set2.filter(|r| !r.is_empty()) else {
        return Err("a non-empty replacement set is required without flag 'd'".into());
    };
    for (c, slot) in table.iter_mut().enumerate() {
        *slot = c as u8;
    }
    let walk: Vec<u8> = if complement {
        (0u8..=255).filter(|&c| !in_set1[usize::from(c)]).collect()
    } else {
        set1
    };
    for (i, &c) in walk.iter().enumerate() {
        table[usize::from(c)] = replacement[i.min(replacement.len() - 1)];
    }
    Ok(Data::Table { delete: false, table })
}

pub(super) fn c_tr<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Table { delete, table } = &p.data else { return None };
    // The input arrives as binary (the declared input type), so the output is binary.
    let input = bytes_of(s)?;
    let out: Vec<u8> = if *delete {
        input.iter().copied().filter(|&c| table[usize::from(c)] != 0).collect()
    } else {
        input.iter().map(|&c| table[usize::from(c)]).collect()
    };
    Some(Sample::Bin(Cow::Owned(out)))
}

/// `has_ctl([mask])`: the mask is a decimal or `0x` hex number of 33 bits, or `any` or `http`.
pub(super) fn prep_has_ctl(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    const ALL_BUT_TAB: u64 = 0x1_FFFF_FDFF;
    const ANY: u64 = 0x1_FFFF_FFFF;
    const HTTP: u64 = 0x2401;
    let text = arg_literal(args, 0).unwrap_or_default();
    let mask = match text.as_str() {
        "" => ALL_BUT_TAB,
        "any" => ANY,
        "http" => HTTP,
        t => {
            let (digits, radix) = if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                (h, 16)
            } else if t.len() > 1 && t.starts_with('0') {
                (&t[1..], 8)
            } else {
                (t, 10)
            };
            let v = u64::from_str_radix(digits, radix).map_err(|_| {
                format!("cannot parse value '{t}'; expecting an integer value (decimal or hex with '0x' prefix)")
            })?;
            if v & !ANY != 0 {
                return Err(format!("unsupported excess bits in argument value {t}"));
            }
            v
        }
    };
    Ok(Data::Mask(mask))
}

pub(super) fn c_has_ctl<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Mask(mask) = p.data else { return None };
    let found = bytes_of(s)?.iter().any(|&c| {
        (c < 0x20 && mask & (1u64 << c) != 0) || (c == 0x7f && mask & (1u64 << 32) != 0)
    });
    bool_out(found)
}
