//! Patterns with `*`, `?` and `[...]`, as Go's `path.Match` reads them: `*` stops at a slash.

use regex::Regex;

/// The pattern as a regular expression for the whole text. `None`: it is not one that Go takes.
pub fn text(pattern: &str) -> Option<String> {
    let mut out = String::from("^");
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '*' => out.push_str("[^/]*"),
            '?' => out.push_str("[^/]"),
            '\\' => push_literal(&mut out, chars.next()?),
            '[' => {
                out.push('[');
                if chars.next_if_eq(&'^').is_some() {
                    out.push('^');
                }
                let mut any = false;
                loop {
                    match chars.next()? {
                        ']' if any => break,
                        '\\' => push_in_class(&mut out, chars.next()?),
                        '-' if any => out.push('-'),
                        c => push_in_class(&mut out, c),
                    }
                    any = true;
                }
                out.push(']');
            }
            c => push_literal(&mut out, c),
        }
    }
    out.push('$');
    Some(out)
}

pub fn regex(pattern: &str, ignore_case: bool) -> Option<Regex> {
    let text = text(pattern)?;
    Regex::new(&if ignore_case { format!("(?i){text}") } else { text }).ok()
}

/// A character that stands for itself in a regular expression.
pub fn push_literal(out: &mut String, c: char) {
    if c.is_ascii_punctuation() && !matches!(c, '/' | '_' | '-' | ',' | ':' | ';' | '"' | '\'' | '=' | '@' | '!' | '%' | '<' | '>' | '`' | '~' | '&' | '#') {
        out.push('\\');
    }
    out.push(c);
}

fn push_in_class(out: &mut String, c: char) {
    if matches!(c, '[' | ']' | '\\' | '^' | '-' | '&' | '~') {
        out.push('\\');
    }
    out.push(c);
}

/// A text that stands for itself.
pub fn literal(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    text.chars().for_each(|c| push_literal(&mut out, c));
    out
}
