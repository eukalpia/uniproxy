//! FIX messages (configuration.txt 7.3.1: `fix_is_valid`, `fix_tag_value`), checked as
//! `src/fix.c` checks them: the tag IDs are numbers allowed by the FIX version, the first three
//! tags are BeginString, BodyLength and MsgType, and the message ends with a CheckSum that
//! matches the byte sum of the message.

use std::borrow::Cow;

use super::{Data, PrepEnv, Prepared, Scratch, arg_literal, bytes_of};
use crate::ctx::Ctx;
use crate::sample::{Arg, Sample};

const DELIMITER: u8 = 0x01;
/// The shortest message that is checked at all (fix-t.h, FIX_MSG_MINSIZE).
const MIN_SIZE: usize = 26;
const TAG_BEGIN_STRING: u32 = 8;
const TAG_BODY_LENGTH: u32 = 9;
const TAG_CHECKSUM: u32 = 10;
const TAG_MSG_TYPE: u32 = 35;
const TAG_SENDER_COMP_ID: u32 = 49;
const TAG_TARGET_COMP_ID: u32 = 56;

/// The version strings, and the highest tag ID each version defines (fix.c, fix_check_id).
/// Tags in the range 10000 to 19999 are user-defined and always accepted.
fn version_max_tag(version: &[u8]) -> Option<u32> {
    Some(match version {
        b"FIX.4.0" => 140,
        b"FIX.4.1" => 211,
        b"FIX.4.2" => 446,
        b"FIX.4.3" => 659,
        b"FIX.4.4" => 956,
        // FIXT.1.1 covers all the 5.0 versions, so the largest range is taken.
        b"FIXT.1.1" => 1621,
        _ => return None,
    })
}

/// `read_uint` (intops.h): the digits at the front of `s`, with unsigned wrap-around. Returns the
/// value and the number of bytes read.
fn read_uint(s: &[u8]) -> (u32, usize) {
    let mut v = 0u32;
    let mut n = 0;
    for &c in s {
        let d = u32::from(c).wrapping_sub(u32::from(b'0'));
        if d > 9 {
            break;
        }
        v = v.wrapping_mul(10).wrapping_add(d);
        n += 1;
    }
    (v, n)
}

/// The tag ID of a tag name (a decimal number), or 0 when it is not valid for `version`.
fn check_id(tag: &[u8], version: Option<&[u8]>) -> u32 {
    let (id, used) = read_uint(tag);
    if used != tag.len() || id == 0 {
        return 0;
    }
    let Some(version) = version else { return id };
    if (10_000..=19_999).contains(&id) {
        return id;
    }
    match version_max_tag(version) {
        Some(max) if id <= max => id,
        _ => 0,
    }
}

/// The FIX version named by a BeginString value, if it is one.
fn fix_version(value: &[u8]) -> Option<&[u8]> {
    if value.len() < 7 {
        return None;
    }
    version_max_tag(value).map(|_| value)
}

/// The tag ID for a tag given as a number or as one of the known names (fix.h, fix_tagid).
fn tag_id(name: &str) -> Option<u32> {
    let id = check_id(name.as_bytes(), None);
    if id != 0 {
        return Some(id);
    }
    let id = if name.eq_ignore_ascii_case("MsgType") {
        TAG_MSG_TYPE
    } else if name.eq_ignore_ascii_case("CheckSum") {
        TAG_CHECKSUM
    } else if name.eq_ignore_ascii_case("BodyLength") {
        TAG_BODY_LENGTH
    } else if name.eq_ignore_ascii_case("TargetCompID") {
        TAG_TARGET_COMP_ID
    } else if name.eq_ignore_ascii_case("BeginString") {
        TAG_BEGIN_STRING
    } else if name.eq_ignore_ascii_case("SenderCompID") {
        TAG_SENDER_COMP_ID
    } else {
        return None;
    };
    Some(id)
}

/// The outcome of the message check: the C code's VALID, NEED_MORE_DATA and INVALID.
#[derive(Debug, PartialEq, Eq)]
enum Check {
    Valid,
    NeedMoreData,
    Invalid,
}

/// The index of the first `=` at or after `from`, and of the first delimiter after it. `None`
/// when either is missing: the message is cut short.
fn eq_and_delim(msg: &[u8], from: usize) -> Option<(usize, usize)> {
    let eq = from + msg[from..].iter().position(|&c| c == b'=')?;
    let delim = eq + msg[eq..].iter().position(|&c| c == DELIMITER)?;
    Some((eq, delim))
}

/// `fix_validate_message` (src/fix.c).
fn validate(msg: &[u8]) -> Check {
    if msg.len() < MIN_SIZE {
        return Check::NeedMoreData;
    }
    let mut pos = 0usize;
    let mut version: Option<&[u8]> = None;
    let mut checksum = 0u8;
    let mut tagnum = 0u32;
    let mut bodylen = 0u32;
    let mut body: Option<usize> = None;
    while pos < msg.len() {
        let Some((eq, delim)) = eq_and_delim(msg, pos) else {
            return Check::NeedMoreData;
        };
        // An empty tag (the '=' comes first) is invalid.
        if eq == pos {
            return Check::Invalid;
        }
        let tag = &msg[pos..eq];
        let value = &msg[eq + 1..delim];
        let tagid = check_id(tag, version);
        if tagid == 0 {
            return Check::Invalid;
        }
        tagnum += 1;
        if tagnum == 1 {
            // The first tag is BeginString, with a version this converter knows.
            if tagid != TAG_BEGIN_STRING {
                return Check::Invalid;
            }
            match fix_version(value) {
                Some(v) => version = Some(v),
                None => return Check::Invalid,
            }
        } else if tagnum == 2 {
            // The second tag is BodyLength, a number that is all the value and not zero.
            if tagid != TAG_BODY_LENGTH {
                return Check::Invalid;
            }
            let (len, used) = read_uint(value);
            if used != value.len() || len == 0 {
                return Check::Invalid;
            }
            bodylen = len;
            body = Some(delim + 1);
        } else if tagnum == 3 {
            // The third tag is MsgType.
            if tagid != TAG_MSG_TYPE {
                return Check::Invalid;
            }
        } else if tagid == TAG_CHECKSUM {
            // CheckSum ends the message. It counts the bytes of the body up to here, and its value
            // is three digits. The C code reads them with strl2ui, which does not check for digits.
            let body_start = body.unwrap_or(0);
            if bodylen as usize != pos - body_start {
                return Check::Invalid;
            }
            if value.len() != 3 {
                return Check::Invalid;
            }
            let sum = value
                .iter()
                .fold(0u32, |i, &c| i.wrapping_mul(10).wrapping_sub(u32::from(b'0')).wrapping_add(u32::from(c)));
            if u32::from(checksum) != sum {
                return Check::Invalid;
            }
            return Check::Valid;
        }
        // Sum of tag=value<delimiter>, as bytes.
        checksum = tag
            .iter()
            .chain(std::iter::once(&b'='))
            .chain(value.iter())
            .chain(std::iter::once(&DELIMITER))
            .fold(checksum, |s, &c| s.wrapping_add(c));
        pos = delim + 1;
    }
    if body.is_some() {
        Check::NeedMoreData
    } else {
        Check::Invalid
    }
}

/// `fix_tag_value`: the value of the first tag `tagid` (fix.c), without validation.
fn tag_value(msg: &[u8], tagid: u32) -> Option<&[u8]> {
    let mut pos = 0usize;
    while pos < msg.len() {
        // Not enough data to find the end of the value: give up without a value.
        let (eq, delim) = eq_and_delim(msg, pos)?;
        if eq == pos {
            return None;
        }
        let id = check_id(&msg[pos..eq], None);
        if id == 0 {
            return None;
        }
        let value = &msg[eq + 1..delim];
        if id == tagid {
            return if value.is_empty() { None } else { Some(value) };
        }
        if id == TAG_CHECKSUM {
            return None;
        }
        pos = delim + 1;
    }
    None
}

/// `fix_tag_value(tag)`: the tag, given as a number or a known name, is resolved once.
pub(super) fn prep_fix_tag_value(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    let name = arg_literal(args, 0).ok_or("expects a tag name or number")?;
    let id = tag_id(&name).ok_or_else(|| format!("Unknown FIX tag name '{name}'"))?;
    Ok(Data::Mask(u64::from(id)))
}

/// `fix_is_valid`: a boolean. A message that is still incomplete gives no value.
pub(super) fn c_fix_is_valid<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    match validate(&bytes_of(s)?) {
        Check::Valid => Some(Sample::Bool(true)),
        Check::Invalid => Some(Sample::Bool(false)),
        Check::NeedMoreData => None,
    }
}

pub(super) fn c_fix_tag_value<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Mask(id) = p.data else { return None };
    let msg = bytes_of(s)?;
    let value = tag_value(&msg, u32::try_from(id).ok()?)?;
    Some(Sample::Bin(Cow::Owned(value.to_vec())))
}
