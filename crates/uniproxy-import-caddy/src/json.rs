//! Whether a text is JSON: Caddy says so of an answer that is an object or a list.

const DEEPEST: usize = 64;

pub fn is_object_or_list(text: &str) -> bool {
    let bytes = text.trim().as_bytes();
    matches!(bytes.first(), Some(b'{' | b'[')) && value(bytes, 0, 0) == Some(bytes.len())
}

/// The texts that the objects of a document have under `key`, at any depth. `None`: it is no JSON, or one of them has
/// an escape that no address has.
pub fn texts_of(text: &str, key: &str) -> Option<Vec<String>> {
    if !is_object_or_list(text) {
        return None;
    }
    let (b, mut at, mut out) = (text.as_bytes(), 0, Vec::new());
    while at < b.len() {
        if b[at] != b'"' {
            at += 1;
            continue;
        }
        let end = string(b, at)?;
        let is_key = b.get(at + 1..end - 1) == Some(key.as_bytes());
        at = end;
        let colon = blanks(b, end);
        if !is_key || b.get(colon) != Some(&b':') {
            continue;
        }
        let from = blanks(b, colon + 1);
        if let Some(end) = string(b, from) {
            let value = text.get(from + 1..end - 1)?.replace("\\/", "/");
            if value.contains('\\') {
                return None;
            }
            out.push(value);
            at = end;
        }
    }
    Some(out)
}

fn blanks(b: &[u8], mut at: usize) -> usize {
    while b.get(at).is_some_and(|c| matches!(c, b' ' | b'\t' | b'\n' | b'\r')) {
        at += 1;
    }
    at
}

/// Where the value that begins at `at` ends.
fn value(b: &[u8], at: usize, depth: usize) -> Option<usize> {
    if depth > DEEPEST {
        return None;
    }
    match b.get(at)? {
        b'{' => list(b, at, b'}', |b, at| {
            let at = blanks(b, string(b, at)?);
            if b.get(at) != Some(&b':') {
                return None;
            }
            value(b, blanks(b, at + 1), depth + 1)
        }),
        b'[' => list(b, at, b']', |b, at| value(b, at, depth + 1)),
        b'"' => string(b, at),
        b'-' | b'0'..=b'9' => {
            let end = b[at..].iter().position(|c| !matches!(c, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')).map_or(b.len(), |n| at + n);
            std::str::from_utf8(&b[at..end]).ok()?.parse::<f64>().ok().map(|_| end)
        }
        _ => ["true", "false", "null"].iter().find(|w| b[at..].starts_with(w.as_bytes())).map(|w| at + w.len()),
    }
}

fn list(b: &[u8], at: usize, close: u8, one: impl Fn(&[u8], usize) -> Option<usize>) -> Option<usize> {
    let mut at = blanks(b, at + 1);
    if b.get(at) == Some(&close) {
        return Some(at + 1);
    }
    loop {
        at = blanks(b, one(b, at)?);
        match b.get(at)? {
            c if *c == close => return Some(at + 1),
            b',' => at = blanks(b, at + 1),
            _ => return None,
        }
    }
}

fn string(b: &[u8], at: usize) -> Option<usize> {
    if b.get(at) != Some(&b'"') {
        return None;
    }
    let mut at = at + 1;
    loop {
        match b.get(at)? {
            b'"' => return Some(at + 1),
            b'\\' => at += 2,
            0..=0x1f => return None,
            _ => at += 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{is_object_or_list, texts_of};

    #[test]
    fn json_and_what_only_looks_like_it() {
        for text in ["{}", "[]", r#" {"a": [1, -2.5, true, null, "x\"}"]} "#, "[[],{}]"] {
            assert!(is_object_or_list(text), "{text}");
        }
        for text in ["", "ok", "1", "{a}", "{\"a\"}", "[1,]", "{\"a\":1", "[1] x", &"[".repeat(500), "[\"\\"] {
            assert!(!is_object_or_list(text), "{text}");
        }
    }

    #[test]
    fn texts_under_a_key() {
        let of = |text: &str| texts_of(text, "u");
        assert_eq!(of(r#"{"a.b": {"u": "https:\/\/x", "v": "u", "w": "\"u\": \"no\""}, "c": [{"u" : "y"}, {"u": 1}]}"#), Some(vec!["https://x".into(), "y".into()]));
        assert_eq!(of("{}"), Some(vec![]));
        assert_eq!(of(r#"{"u": "a\u0041"}"#), None);
        assert_eq!(of(r#"{"u": "a""#), None);
    }
}
