//! Line and word parsing (section 2.2) and the grammar of sample expressions (7.3).

use std::fmt;

use crate::sample::Arg;

/// A configuration error with the byte offset of the offending word in the parsed text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub pos: usize,
    pub message: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "at offset {}: {}", self.pos, self.message)
    }
}

impl std::error::Error for ParseError {}

pub(super) fn err<T>(pos: usize, message: impl Into<String>) -> Result<T, ParseError> {
    Err(ParseError { pos, message: message.into() })
}

// ---------------------------------------------------------------------------------------------
// Word splitting (section 2.2).
// ---------------------------------------------------------------------------------------------

/// A word of a configuration line and where it starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Word {
    pub text: String,
    pub pos: usize,
}

/// Splits `line` into words. An unquoted `#` starts a comment.
pub fn split_words(line: &str) -> Result<Vec<Word>, ParseError> {
    let bytes = line.as_bytes();
    let mut words = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if matches!(bytes[i], b' ' | b'\t') {
            i += 1;
            continue;
        }
        if bytes[i] == b'#' {
            break;
        }
        let start = i;
        let mut text: Vec<u8> = Vec::new();
        while i < bytes.len() && !matches!(bytes[i], b' ' | b'\t') {
            match bytes[i] {
                b'#' => break,
                b'\'' => {
                    let close = bytes[i + 1..]
                        .iter()
                        .position(|&c| c == b'\'')
                        .ok_or(ParseError { pos: i, message: "unterminated single quote".into() })?;
                    text.extend_from_slice(&bytes[i + 1..i + 1 + close]);
                    i += close + 2;
                }
                b'"' => {
                    i += 1;
                    loop {
                        match bytes.get(i) {
                            None => return err(start, "unterminated double quote"),
                            Some(b'"') => {
                                i += 1;
                                break;
                            }
                            Some(b'\\') => {
                                let (decoded, used) = decode_escape(&bytes[i..], line, i)?;
                                text.extend_from_slice(&decoded);
                                i += used;
                            }
                            Some(&c) => {
                                text.push(c);
                                i += 1;
                            }
                        }
                    }
                }
                b'\\' => {
                    let (decoded, used) = decode_escape(&bytes[i..], line, i)?;
                    text.extend_from_slice(&decoded);
                    i += used;
                }
                c => {
                    text.push(c);
                    i += 1;
                }
            }
        }
        let text = String::from_utf8(text).map_err(|_| ParseError {
            pos: start,
            message: "word is not valid UTF-8".into(),
        })?;
        words.push(Word { text, pos: start });
    }
    Ok(words)
}

/// Decodes the escape at `bytes[0]` (a backslash). Returns the bytes and how many input bytes
/// were consumed. Unknown escapes keep the backslash and the following character.
fn decode_escape(bytes: &[u8], line: &str, pos: usize) -> Result<(Vec<u8>, usize), ParseError> {
    let Some(&next) = bytes.get(1) else {
        return Ok((vec![b'\\'], 1));
    };
    Ok(match next {
        b' ' | b'\t' | b'#' | b'\'' | b'"' | b'\\' | b'$' => (vec![next], 2),
        b'n' => (vec![b'\n'], 2),
        b'r' => (vec![b'\r'], 2),
        b't' => (vec![b'\t'], 2),
        b'x' => {
            let hex = bytes.get(2..4).and_then(|h| std::str::from_utf8(h).ok());
            match hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                Some(v) => (vec![v], 4),
                None => {
                    return Err(ParseError {
                        pos,
                        message: format!("invalid \\x escape in '{line}'"),
                    });
                }
            }
        }
        _ => {
            // Keep the backslash and the character after it, whole UTF-8 sequences included.
            let ch_len = std::str::from_utf8(&bytes[1..])
                .ok()
                .and_then(|s| s.chars().next())
                .map_or(1, char::len_utf8);
            let mut out = vec![b'\\'];
            out.extend_from_slice(&bytes[1..1 + ch_len]);
            (out, 1 + ch_len)
        }
    })
}

/// Splits `text` at top-level commas, leaving quotes and parentheses intact.
fn split_top(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut start = 0;
    for (i, c) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match quote {
            Some(q) => {
                if q == '"' && c == '\\' {
                    escaped = true;
                } else if c == q {
                    quote = None;
                }
            }
            None => match c {
                '\\' => escaped = true,
                '\'' | '"' => quote = Some(c),
                '(' => depth += 1,
                ')' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    out.push(&text[start..i]);
                    start = i + 1;
                }
                _ => {}
            },
        }
    }
    out.push(&text[start..]);
    out
}

/// Second-level unquoting of one call argument. Returns the value and whether it was quoted.
fn unquote_arg(raw: &str, pos: usize) -> Result<(String, bool), ParseError> {
    let mut out = String::with_capacity(raw.len());
    let mut quoted = false;
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                quoted = true;
                loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some(x) => out.push(x),
                        None => return err(pos, "unterminated quote in argument"),
                    }
                }
            }
            '"' => {
                quoted = true;
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            Some(e @ ('\\' | '"' | '\'' | ',' | '(' | ')' | ' ')) => out.push(e),
                            Some('n') => out.push('\n'),
                            Some('r') => out.push('\r'),
                            Some('t') => out.push('\t'),
                            Some(other) => {
                                out.push('\\');
                                out.push(other);
                            }
                            None => return err(pos, "unterminated quote in argument"),
                        },
                        Some(x) => out.push(x),
                        None => return err(pos, "unterminated quote in argument"),
                    }
                }
            }
            '\\' => match chars.next() {
                Some(e @ ('\\' | '"' | '\'' | ',' | '(' | ')' | ' ')) => out.push(e),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            },
            other => out.push(other),
        }
    }
    Ok((out, quoted))
}

/// Classifies an argument: an unquoted canonical decimal integer is [`Arg::Int`], anything else
/// is [`Arg::Str`]. Leading zeros keep the text, so `bin(0017)` still reaches the fetch as the
/// hex string "0017".
fn classify_arg(text: String, quoted: bool) -> Arg {
    if !quoted
        && let Ok(v) = text.parse::<i64>()
        && v.to_string() == text
    {
        return Arg::Int(v);
    }
    Arg::Str(text)
}

/// One `name(args)` call of a sample expression, before lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Call {
    pub(super) name: String,
    pub(super) args: Vec<Arg>,
    /// Whether the call had parentheses (a bare name has none).
    parens: bool,
}

fn parse_call(piece: &str, pos: usize) -> Result<Call, ParseError> {
    let (name, rest) = match piece.find('(') {
        Some(i) => (&piece[..i], Some(&piece[i..])),
        None => (piece, None),
    };
    if name.is_empty() {
        return err(pos, format!("empty converter or fetch name in '{piece}'"));
    }
    if !name
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b':'))
    {
        return err(pos, format!("invalid name '{name}'"));
    }
    let Some(rest) = rest else {
        return Ok(Call { name: name.to_owned(), args: Vec::new(), parens: false });
    };
    let Some(inner) = rest.strip_prefix('(').and_then(|r| r.strip_suffix(')')) else {
        return err(pos, format!("missing ')' in '{piece}'"));
    };
    let args = if inner.trim().is_empty() {
        Vec::new()
    } else {
        let mut out = Vec::new();
        for raw in split_top(inner) {
            let (value, quoted) = unquote_arg(raw, pos)?;
            out.push(classify_arg(value, quoted));
        }
        out
    };
    Ok(Call { name: name.to_owned(), args, parens: true })
}

/// Splits a sample expression into its calls: the fetch, then the converters.
pub(super) fn parse_expr_calls(text: &str, pos: usize) -> Result<Vec<Call>, ParseError> {
    split_top(text).into_iter().map(|p| parse_call(p, pos)).collect()
}
