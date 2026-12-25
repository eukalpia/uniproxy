//! `set-vars-from-map`: one variable per entry of a two-column list, read by the rule as it runs.

use std::borrow::Cow;

use uniproxy_acl::conv::is_var_name;
use uniproxy_acl::lists::List;
use uniproxy_acl::sample::Sample;

use crate::edits::Edits;
use crate::rule::MapValue;

/// The entries that the rule processes, the invalid ones included, as HAProxy counts them. A
/// name that is not a variable name, or a value that the type does not take, is skipped.
pub(super) fn set_from_map(edits: &mut Edits, scope: &str, list: &List, kind: MapValue, max: usize) {
    let Some((entries, _)) = list.page(None, 0, max) else { return };
    for (_, entry) in entries {
        let Ok(key) = std::str::from_utf8(&entry.key) else { continue };
        // The doc allows only these characters in the name (is_var_name allows `-` too).
        if key.is_empty() || !key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'.') {
            continue;
        }
        let name = format!("{scope}.{key}");
        if !is_var_name(&name) {
            continue;
        }
        if let Some(value) = value_of(&entry.value, kind) {
            edits.set_var(&name, Some(value));
        }
    }
}

fn value_of(text: &[u8], kind: MapValue) -> Option<Sample<'static>> {
    Some(match kind {
        MapValue::Str => Sample::Str(Cow::Owned(text.to_vec())),
        MapValue::Int => Sample::Int(strict_int(text)?),
        MapValue::Bool => {
            if text.eq_ignore_ascii_case(b"true") {
                Sample::Bool(true)
            } else if text.eq_ignore_ascii_case(b"false") {
                Sample::Bool(false)
            } else {
                match strict_int(text)? {
                    0 => Sample::Bool(false),
                    1 => Sample::Bool(true),
                    _ => return None,
                }
            }
        }
    })
}

/// An optional sign and decimal digits, and nothing else; a value out of range is refused.
fn strict_int(text: &[u8]) -> Option<i64> {
    let (negative, digits) = match text.first()? {
        b'-' => (true, &text[1..]),
        b'+' => (false, &text[1..]),
        _ => (false, text),
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let magnitude: i128 = std::str::from_utf8(digits).ok()?.parse().ok()?;
    i64::try_from(if negative { -magnitude } else { magnitude }).ok()
}
