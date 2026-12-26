//! Tokenizer for userlist lines: whitespace-separated words with HAProxy-style quoting.
//!
//! Supported: `'...'` (literal), `"..."` (with `\"` and `\\`), a backslash outside quotes, and
//! `#` starting a comment when it begins a word. This is a subset of HAProxy section 2.2.

/// `word` as a line has to have it to mean just that, whatever characters are in it.
pub fn quoted(word: &str) -> String {
    let mut out = String::with_capacity(word.len() + 2);
    out.push('"');
    for c in word.chars() {
        if matches!(c, '"' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

pub(crate) fn tokenize(line: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut chars = line.chars().peekable();
    loop {
        while matches!(chars.peek(), Some(' ' | '\t')) {
            chars.next();
        }
        match chars.peek() {
            None => break,
            Some('#') => break,
            Some(_) => {}
        }
        let mut word = String::new();
        while let Some(&c) = chars.peek() {
            match c {
                ' ' | '\t' => break,
                '\'' => {
                    chars.next();
                    loop {
                        match chars.next() {
                            Some('\'') => break,
                            Some(x) => word.push(x),
                            None => return Err("unterminated single quote".into()),
                        }
                    }
                }
                '"' => {
                    chars.next();
                    loop {
                        match chars.next() {
                            Some('"') => break,
                            Some('\\') => match chars.next() {
                                Some(x @ ('"' | '\\')) => word.push(x),
                                Some(x) => {
                                    word.push('\\');
                                    word.push(x);
                                }
                                None => return Err("unterminated double quote".into()),
                            },
                            Some(x) => word.push(x),
                            None => return Err("unterminated double quote".into()),
                        }
                    }
                }
                '\\' => {
                    chars.next();
                    match chars.next() {
                        Some(x) => word.push(x),
                        None => return Err("dangling backslash at end of line".into()),
                    }
                }
                _ => {
                    chars.next();
                    word.push(c);
                }
            }
        }
        out.push(word);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    proptest::proptest! {
        #[test]
        fn a_quoted_word_is_read_as_it_was(words in proptest::collection::vec("([ \t#'\"\\\\]|\\PC){0,12}", 0..4)) {
            let line: Vec<String> = words.iter().map(|w| quoted(w)).collect();
            assert_eq!(tokenize(&line.join(" ")), Ok(words));
        }
    }
}
