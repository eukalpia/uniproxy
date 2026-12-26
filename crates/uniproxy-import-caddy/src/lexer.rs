//! The tokens of a Caddyfile, as Caddy cuts them: words at blanks, `"..."` in which `\"` is a quote, `` `...` ``
//! in which nothing is special, heredocs (`<<END`), `#` at the beginning of a word, and a backslash that joins
//! two lines. `{$NAME}` and `{$NAME:default}` are replaced before anything is cut.

/// The most characters that a file may have, with the values of the environment in it.
const MOST: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub text: String,
    /// The line of its first character, from 1, and that of its last one.
    pub line: usize,
    pub end: usize,
    /// It stood in no quotes: only such a brace opens or closes a block.
    pub plain: bool,
}

/// What is wrong, and in which line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bad(pub usize, pub String);

/// A character and its line in the file. (A value of the environment may have lines of its own.)
type Char = (char, usize);

/// The text with the values of the environment in it. `value` gives the value of a name, or says why there is
/// none; it is asked with the line and with what the file has for a default.
pub fn substitute(src: &str, mut value: impl FnMut(&str, Option<&str>, usize) -> String) -> Result<Vec<Char>, Bad> {
    let mut out: Vec<Char> = Vec::with_capacity(src.len());
    let mut line = 1;
    let mut rest = src.strip_prefix('\u{FEFF}').unwrap_or(src);
    while let Some(c) = rest.chars().next() {
        if out.len() > MOST {
            return Err(Bad(line, format!("файл длиннее {MOST} знаков")));
        }
        if let Some(inner) = rest.strip_prefix("{$")
            && let Some(close) = inner.find('}')
            && !inner[..close].contains('\n')
        {
            let (name, default) = match inner[..close].split_once(':') {
                Some((name, default)) => (name, Some(default)),
                None => (&inner[..close], None),
            };
            // (A comment may name what nobody has set.)
            let start = out.iter().rposition(|(c, _)| *c == '\n').map_or(0, |i| i + 1);
            let in_comment = out[start..].iter().find(|(c, _)| !c.is_whitespace()).is_some_and(|(c, _)| *c == '#');
            if !in_comment {
                out.extend(value(name, default, line).chars().map(|c| (c, line)));
            }
            rest = &inner[close + 1..];
            continue;
        }
        out.push((c, line));
        line += usize::from(c == '\n');
        rest = &rest[c.len_utf8()..];
    }
    Ok(out)
}

pub fn tokens(text: &[Char]) -> Result<Vec<Token>, Bad> {
    let mut lexer = Lexer { text, at: 0 };
    let mut out = Vec::new();
    while let Some(token) = lexer.next()? {
        out.push(token);
    }
    Ok(out)
}

struct Lexer<'a> {
    text: &'a [Char],
    at: usize,
}

impl Lexer<'_> {
    fn peek(&self) -> Option<char> {
        self.text.get(self.at).map(|(c, _)| *c)
    }

    /// The line of the character at `i`, or of the last one.
    fn line_at(&self, i: usize) -> usize {
        self.text.get(i).or(self.text.last()).map_or(1, |(_, line)| *line)
    }

    fn token(&self, text: String, from: usize, plain: bool) -> Token {
        Token { text, line: self.line_at(from), end: self.line_at(self.at.saturating_sub(1).max(from)), plain }
    }

    fn skip_blanks(&mut self) {
        while let Some(c) = self.peek() {
            match c {
                '#' => {
                    while self.peek().is_some_and(|c| c != '\n') {
                        self.at += 1;
                    }
                }
                // The next line goes on with this one: the tokens of both have one line, so that of the
                // break is told of in `joined`.
                c if c.is_whitespace() => self.at += 1,
                _ => return,
            }
        }
    }

    fn next(&mut self) -> Result<Option<Token>, Bad> {
        self.skip_blanks();
        let from = self.at;
        match self.peek() {
            None => Ok(None),
            Some(quote @ ('"' | '`')) => self.quoted(quote, from).map(Some),
            Some(_) => self.word(from).map(Some),
        }
    }

    fn quoted(&mut self, quote: char, from: usize) -> Result<Token, Bad> {
        self.at += 1;
        let mut text = String::new();
        while let Some(c) = self.peek() {
            self.at += 1;
            match c {
                c if c == quote => return Ok(self.token(text, from, false)),
                '\\' if quote == '"' && self.peek() == Some('"') => {
                    text.push('"');
                    self.at += 1;
                }
                '\r' if self.peek() == Some('\n') => {}
                c => text.push(c),
            }
        }
        Err(Bad(self.line_at(from), format!("кавычка {quote} не закрыта")))
    }

    fn word(&mut self, from: usize) -> Result<Token, Bad> {
        let mut text = String::new();
        while let Some(c) = self.peek() {
            if c == '\\' {
                match self.text.get(self.at + 1).map(|(c, _)| *c) {
                    // The line goes on in the next one.
                    Some('\n') if text.is_empty() => {
                        self.at += 2;
                        return self.joined(from);
                    }
                    Some('\r') if text.is_empty() && self.text.get(self.at + 2).is_some_and(|(c, _)| *c == '\n') => {
                        self.at += 3;
                        return self.joined(from);
                    }
                    Some('<') if text.is_empty() => {
                        self.at += 1;
                        while let Some('<') = self.peek() {
                            text.push('<');
                            self.at += 1;
                        }
                        continue;
                    }
                    _ => {}
                }
            }
            if c.is_whitespace() {
                break;
            }
            text.push(c);
            self.at += 1;
        }
        let escaped = self.text.get(from).is_some_and(|(c, _)| *c == '\\');
        match text.strip_prefix("<<").filter(|_| !escaped && self.peek() != Some(' ')) {
            Some(marker) if self.peek().is_some() => self.heredoc(marker, from),
            _ => Ok(self.token(text, from, true)),
        }
    }

    /// The first word of the next line, as one of the line before.
    fn joined(&mut self, from: usize) -> Result<Token, Bad> {
        let line = self.line_at(from);
        match self.next()? {
            Some(next) => Ok(Token { line, ..next }),
            None => Err(Bad(line, "после \\ в конце строки нет следующей строки".into())),
        }
    }

    fn heredoc(&mut self, marker: &str, from: usize) -> Result<Token, Bad> {
        let line = self.line_at(from);
        if marker.is_empty() || !marker.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-')) {
            return Err(Bad(line, format!("heredoc: метка после << — буквы, цифры, - и _, а не \"{marker}\"")));
        }
        while self.peek().is_some_and(|c| c != '\n') {
            if self.peek().is_some_and(|c| !c.is_whitespace()) {
                return Err(Bad(line, format!("heredoc: после <<{marker} нужна новая строка")));
            }
            self.at += 1;
        }
        self.at += 1;
        let mut text = String::new();
        while let Some(c) = self.peek() {
            self.at += 1;
            text.push(c);
            if text.ends_with(marker) {
                let body = &text[..text.len() - marker.len()];
                let text = unindented(body).ok_or_else(|| Bad(line, format!("heredoc <<{marker}: отступ строки меньше, чем у закрывающей метки")))?;
                return Ok(self.token(text, from, false));
            }
        }
        Err(Bad(line, format!("heredoc: нет закрывающей метки {marker}")))
    }
}

/// The lines without the blanks that stand before the closing marker, and without the last line break.
fn unindented(body: &str) -> Option<String> {
    let body = body.replace("\r\n", "\n");
    let (lines, indent) = body.rsplit_once('\n').unwrap_or(("", &body));
    if !indent.chars().all(char::is_whitespace) {
        // The marker stood in the middle of a line: there is nothing to take away.
        return Some(body);
    }
    let cut = |line: &str| if line.trim().is_empty() { Some(line.strip_prefix(indent).unwrap_or("").to_owned()) } else { line.strip_prefix(indent).map(str::to_owned) };
    lines.split('\n').map(cut).collect::<Option<Vec<_>>>().map(|lines| lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cut(src: &str) -> Vec<(String, usize)> {
        let text = substitute(src, |_, default, _| default.unwrap_or_default().to_owned()).unwrap();
        tokens(&text).unwrap().into_iter().map(|t| (t.text, t.line)).collect()
    }

    fn texts(src: &str) -> Vec<String> {
        cut(src).into_iter().map(|(text, _)| text).collect()
    }

    #[test]
    fn words_quotes_and_comments() {
        assert_eq!(texts("a \"b c\" d#e # f\ng"), ["a", "b c", "d#e", "g"]);
        assert_eq!(texts(r#""a \"b\" \n" `c "d" \`"#), [r#"a "b" \n"#, r#"c "d" \"#]);
        assert_eq!(texts("\"\" x"), ["", "x"]);
        assert_eq!(texts("a\"b\" c\\d"), ["a\"b\"", "c\\d"]);
    }

    #[test]
    fn lines_are_counted_through_quotes_and_breaks() {
        assert_eq!(cut("a \"x\ny\" b\nc"), [("a".into(), 1), ("x\ny".into(), 1), ("b".into(), 2), ("c".into(), 3)]);
        assert_eq!(cut("a \\\n  b\nc"), [("a".into(), 1), ("b".into(), 1), ("c".into(), 3)]);
        assert_eq!(cut("a\r\nb"), [("a".into(), 1), ("b".into(), 2)]);
    }

    #[test]
    fn a_heredoc_loses_the_indent_of_its_marker() {
        assert_eq!(texts("respond <<HTML\n    <p>\n      x\n    </p>\n    HTML 200"), ["respond", "<p>\n  x\n</p>", "200"]);
        assert_eq!(texts("respond <<E\na\n\nE"), ["respond", "a\n"]);
        assert_eq!(texts("a \\<<b c"), ["a", "<<b", "c"]);
        assert_eq!(texts("a << b"), ["a", "<<", "b"]);
        let bad = |src: &str| tokens(&substitute(src, |_, _, _| String::new()).unwrap()).unwrap_err();
        assert_eq!(bad("x <<E\n a\n  E").0, 1);
        assert_eq!(bad("x\ny <<E\n a").0, 2);
        assert_eq!(bad("\n\"abc").0, 2);
    }

    #[test]
    fn the_environment_comes_before_the_words() {
        assert_eq!(texts("{$A:x y}.com {b}"), ["x", "y.com", "{b}"]);
        assert_eq!(texts("# {$NONE}\na"), ["a"]);
        assert_eq!(cut("{$A:1}\n{$B:2}"), [("1".into(), 1), ("2".into(), 2)]);
    }
}
