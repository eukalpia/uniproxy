//! The conditions of `if` and `elif`, as nginx has them.

use regex::bytes::RegexBuilder;

/// An expression may take so many bytes when it is made ready.
const EXPRESSION: usize = 64 * 1024;

/// Whether `text` holds: `$name` (it is there and not empty), `$name = text`, `$name != text`, and the same
/// with `/expression/`. `expand` puts the values into a text, if it does not become too long by that. `None`: it is no
/// condition, or nobody can say whether it holds.
///
/// The text is taken apart first: a value cannot change what is compared.
pub(crate) fn holds(text: &[u8], expand: &dyn Fn(&[u8]) -> Option<Vec<u8>>) -> Option<bool> {
    let Some(at) = text.iter().position(|b| *b == b'=') else {
        let text = text.trim_ascii();
        return if text.is_empty() { None } else { expand(text).map(|value| !value.is_empty()) };
    };
    let (left, right) = (&text[..at], text[at + 1..].trim_ascii());
    let (left, equal) = left.strip_suffix(b"!").map_or((left, true), |left| (left, false));
    let left = left.trim_ascii();
    if left.is_empty() {
        return None;
    }
    let value = expand(left)?;
    let same = match right {
        [b'/', expression @ .., b'/'] => {
            let expression = std::str::from_utf8(expression).ok()?;
            let expression = RegexBuilder::new(expression).unicode(false).size_limit(EXPRESSION).dfa_size_limit(EXPRESSION).build().ok()?;
            expression.is_match(&value)
        }
        [b'/', ..] => return None,
        _ => expand(right)? == value,
    };
    Some(same == equal)
}
