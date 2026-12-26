//! How texts are written into a rule, which is cut into words as a line of haproxy.cfg is.

/// `text` as one word of a rule.
pub fn word(text: &str) -> String {
    let is_plain = |c: char| !(c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '\\' | '#' | '$'));
    if !text.is_empty() && text.chars().all(is_plain) { text.to_owned() } else { quoted(text) }
}

fn quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' | '\\' | '$' => out.extend(['\\', c]),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_ascii_control() => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// `text` as an argument of a fetch or a converter: these are quoted once more, inside of the word.
pub fn arg(text: &str) -> String {
    let is_plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ':');
    if !text.is_empty() && text.chars().all(is_plain) && text.parse::<i64>().is_err() {
        return text.to_owned();
    }
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' | '\\' => out.extend(['\\', c]),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A text without placeholders in a place where `%` begins one.
pub fn literal(text: &str) -> String {
    text.replace('%', "%%")
}

/// A value of an ACL.
pub fn pattern(text: &str) -> String {
    word(text)
}

/// The patterns of an ACL behind its flags: `--` ends these where a pattern looks like one.
pub fn patterns<'a>(all: impl IntoIterator<Item = &'a str>) -> String {
    let all: Vec<&str> = all.into_iter().collect();
    let dashes = if all.iter().any(|p| p.starts_with('-')) { "-- " } else { "" };
    format!("{dashes}{}", all.iter().map(|p| pattern(p)).collect::<Vec<_>>().join(" "))
}

/// A name in the names of variables: letters, digits and `_`.
pub fn ident(text: &str) -> String {
    text.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' }).collect()
}
