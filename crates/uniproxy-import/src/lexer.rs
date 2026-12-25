//! Разбиение строки конфига на слова по правилам HAProxy (`configuration.txt`, раздел 2.2).
//!
//! - Слова разделяются пробелами и табами, не защищёнными кавычками или обратным слешем.
//! - `#` вне кавычек и не экранированный начинает комментарий до конца строки.
//! - Одинарные кавычки: всё внутри буквально.
//! - Двойные кавычки: экранирование и подстановка переменных окружения (2.3): `$NAME`,
//!   `${NAME}`, `${NAME-значение}`. Вне двойных кавычек `$` ничего не значит.
//! - Продолжения строк обратным слешем в HAProxy нет, поэтому здесь тоже нет.
//!
//! Подстановка происходит до разбора директивы, как в HAProxy. Строка, которую получают правила,
//! уже подставленная: `Split::src`. Позиции слов в ней, поэтому текст правила берётся из неё.

use std::iter::Peekable;
use std::str::CharIndices;

use crate::env::{self, Env};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Word {
    pub text: String,
    /// Байтовое начало слова в `Split::src` (с открывающей кавычкой, если она есть).
    pub start: usize,
    /// Байтовый конец слова в `Split::src` (не включительно).
    pub end: usize,
}

impl Word {
    pub fn is(&self, s: &str) -> bool {
        self.text == s
    }
}

/// Ошибка разбора строки: текст без номера строки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LexError(pub String);

/// Результат разбора строки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Split {
    pub words: Vec<Word>,
    /// Строка после подстановки переменных. Совпадает с исходной, если переменных нет.
    pub src: String,
    /// Имена переменных, которых не было и для которых не задано значение по умолчанию:
    /// подставлена пустая строка.
    pub undefined: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Normal,
    Single,
    Double,
}

/// Одна подстановка: байты `[at, at + len)` исходной строки заменены значением длиной `value_len`.
#[derive(Clone, Copy)]
struct Sub {
    at: usize,
    len: usize,
    value_len: usize,
}

/// The most bytes that the variables of one line may add to it: `setenv` values are made of others,
/// so a line that repeats a big one would grow without bound.
const MAX_EXPANSION: usize = 1024 * 1024;

pub fn split(line: &str, env: &Env) -> Result<Split, LexError> {
    let mut words: Vec<Word> = Vec::new();
    let mut expanded = 0usize;
    let mut cur = String::new();
    let mut in_word = false;
    let mut start = 0;
    let mut state = State::Normal;
    let mut subs: Vec<(Sub, String)> = Vec::new();
    let mut undefined: Vec<String> = Vec::new();
    let mut chars = line.char_indices().peekable();

    while let Some((i, c)) = chars.next() {
        match state {
            State::Normal => match c {
                ' ' | '\t' => finish(&mut words, &mut cur, &mut in_word, start, i),
                '#' => {
                    finish(&mut words, &mut cur, &mut in_word, start, i);
                    break;
                }
                '\'' => {
                    begin(&mut in_word, &mut start, i);
                    state = State::Single;
                }
                '"' => {
                    begin(&mut in_word, &mut start, i);
                    state = State::Double;
                }
                '\\' => {
                    begin(&mut in_word, &mut start, i);
                    cur.push(escape(&mut chars)?);
                }
                _ => {
                    begin(&mut in_word, &mut start, i);
                    cur.push(c);
                }
            },
            State::Single => {
                if c == '\'' {
                    state = State::Normal;
                } else {
                    cur.push(c);
                }
            }
            State::Double => match c {
                '"' => state = State::Normal,
                '\\' => cur.push(escape(&mut chars)?),
                '$' => match reference(line, i, env)? {
                    Some(r) => {
                        let end = i + r.len;
                        while chars.peek().is_some_and(|&(j, _)| j < end) {
                            chars.next();
                        }
                        if r.undefined {
                            undefined.push(r.name);
                        }
                        expanded += r.value.len();
                        if expanded > MAX_EXPANSION {
                            return Err(LexError("подстановка переменных длиннее 1 МиБ в одной строке".into()));
                        }
                        cur.push_str(&r.value);
                        // The rules read the line once more: there the value must not end the quotes.
                        let value = quoted(&r.value);
                        subs.push((Sub { at: i, len: r.len, value_len: value.len() }, value));
                    }
                    None => cur.push('$'),
                },
                _ => cur.push(c),
            },
        }
    }

    if state != State::Normal {
        return Err(LexError("незакрытая кавычка".into()));
    }
    finish(&mut words, &mut cur, &mut in_word, start, line.len());

    let src = expand(line, &subs);
    for w in &mut words {
        w.start = map_pos(w.start, &subs);
        w.end = map_pos(w.end, &subs);
    }
    Ok(Split { words, src, undefined })
}

fn begin(in_word: &mut bool, start: &mut usize, at: usize) {
    if !*in_word {
        *in_word = true;
        *start = at;
    }
}

fn finish(words: &mut Vec<Word>, cur: &mut String, in_word: &mut bool, start: usize, end: usize) {
    if *in_word {
        words.push(Word { text: std::mem::take(cur), start, end });
    }
    *in_word = false;
}

/// Ссылка на переменную, начинающаяся с `$` в позиции `at`.
struct Reference {
    /// Длина ссылки в байтах, включая `$`.
    len: usize,
    name: String,
    value: String,
    undefined: bool,
}

/// `None`, если после `$` нет имени: тогда `$` остаётся буквой.
fn reference(line: &str, at: usize, env: &Env) -> Result<Option<Reference>, LexError> {
    let rest = &line[at + 1..];
    let (braced, body) = match rest.strip_prefix('{') {
        Some(b) => (true, b),
        None => (false, rest),
    };
    let name_len = body.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(body.len());
    let name = &body[..name_len];
    if name.is_empty() && !braced {
        return Ok(None);
    }
    if !env::valid_name(name) {
        return Err(LexError(format!("неверное имя переменной окружения: \"{name}\"")));
    }
    if !braced {
        let value = env.get(name);
        return Ok(Some(Reference {
            len: 1 + name_len,
            name: name.to_string(),
            undefined: value.is_none(),
            value: value.unwrap_or("").to_string(),
        }));
    }
    let after = &body[name_len..];
    if after.starts_with("[*]") {
        return Err(LexError(format!("${{{name}[*]}}: список значений переменной не поддерживается")));
    }
    let (default, close) = match after.strip_prefix('-') {
        Some(tail) => match tail.find('}') {
            Some(p) => (Some(&tail[..p]), p + 1 + 1),
            None => return Err(LexError(format!("незакрытая фигурная скобка в ${{{name}-...}}"))),
        },
        None => match after.strip_prefix('}') {
            Some(_) => (None, 1),
            None => return Err(LexError(format!("незакрытая фигурная скобка в ${{{name}}}"))),
        },
    };
    let len = 1 + 1 + name_len + close;
    let value = match env.get(name) {
        Some(v) => Reference { len, name: name.to_string(), value: v.to_string(), undefined: false },
        None => Reference {
            len,
            name: name.to_string(),
            value: default.unwrap_or("").to_string(),
            undefined: default.is_none(),
        },
    };
    Ok(Some(value))
}

/// Значение переменной, как его пишут внутри двойных кавычек.
fn quoted(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        if matches!(c, '"' | '\\' | '$') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Строка с подставленными значениями вместо ссылок.
fn expand(line: &str, subs: &[(Sub, String)]) -> String {
    if subs.is_empty() {
        return line.to_string();
    }
    let mut out = String::with_capacity(line.len());
    let mut last = 0;
    for (sub, value) in subs {
        out.push_str(&line[last..sub.at]);
        out.push_str(value);
        last = sub.at + sub.len;
    }
    out.push_str(&line[last..]);
    out
}

/// Позиция в исходной строке → позиция в подставленной.
fn map_pos(pos: usize, subs: &[(Sub, String)]) -> usize {
    let mut shift: isize = 0;
    for (sub, _) in subs {
        if sub.at + sub.len <= pos {
            shift += sub.value_len as isize - sub.len as isize;
        }
    }
    (pos as isize + shift) as usize
}

/// Экранированный символ после `\`. Допустимы символы из таблицы HAProxy и `\xNN`.
fn escape(chars: &mut Peekable<CharIndices<'_>>) -> Result<char, LexError> {
    let Some((_, c)) = chars.next() else {
        return Err(LexError("обратный слеш в конце строки".into()));
    };
    Ok(match c {
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        ' ' | '\t' | '#' | '\\' | '\'' | '"' | '$' => c,
        'x' => {
            let hi = chars.next().and_then(|(_, h)| h.to_digit(16));
            let lo = chars.next().and_then(|(_, l)| l.to_digit(16));
            match (hi, lo) {
                (Some(h), Some(l)) => char::from((h * 16 + l) as u8),
                _ => return Err(LexError("неверная escape-последовательность \\x".into())),
            }
        }
        other => {
            return Err(LexError(format!(
                "неизвестная escape-последовательность \\{other}"
            )));
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> Env {
        let mut e = Env::default();
        for (k, v) in pairs {
            e.set(k, v).unwrap();
        }
        e
    }

    #[test]
    fn variables_are_expanded_only_inside_double_quotes() {
        let e = env(&[("PORT", "8080")]);
        let s = split("server s1 \"10.0.0.1:${PORT}\" $PORT '${PORT}'", &e).unwrap();
        let texts: Vec<&str> = s.words.iter().map(|w| w.text.as_str()).collect();
        assert_eq!(texts, ["server", "s1", "10.0.0.1:8080", "$PORT", "${PORT}"]);
        assert_eq!(s.src, "server s1 \"10.0.0.1:8080\" $PORT '${PORT}'");
    }

    #[test]
    fn word_positions_point_into_the_expanded_line() {
        let e = env(&[("LONG", "abcdefgh")]);
        let s = split("a \"$LONG\" b", &e).unwrap();
        let w = &s.words[1];
        assert_eq!(&s.src[w.start..w.end], "\"abcdefgh\"");
        assert_eq!(&s.src[s.words[2].start..s.words[2].end], "b");
    }

    /// The value of a variable is a value, whatever it has in it: read again as a rule, the line
    /// has the same words.
    #[test]
    fn a_value_cannot_get_out_of_its_quotes() {
        for value in ["a\" b \"c", "\\", "a\\\" # x", "$HOME", "'", "\\n"] {
            let e = env(&[("V", value)]);
            let s = split("set-header X \"[${V}]\" if ok", &e).unwrap();
            let texts = |words: &[Word]| words.iter().map(|w| w.text.clone()).collect::<Vec<_>>();
            assert_eq!(texts(&s.words), ["set-header", "X", &format!("[{value}]"), "if", "ok"]);
            assert_eq!(texts(&split(&s.src, &Env::default()).unwrap().words), texts(&s.words), "{}", s.src);
        }
    }

    #[test]
    fn default_applies_only_when_the_variable_is_unset() {
        let e = env(&[("SET", "")]);
        let s = split("\"${SET-x}|${NOPE-y}|${NOPE}\"", &e).unwrap();
        assert_eq!(s.words[0].text, "|y|");
        assert_eq!(s.undefined, ["NOPE"]);
    }

    #[test]
    fn undefined_without_default_is_empty_and_reported() {
        let s = split("\"a${MISSING}b\"", &Env::default()).unwrap();
        assert_eq!(s.words[0].text, "ab");
        assert_eq!(s.undefined, ["MISSING"]);
    }

    #[test]
    fn list_expansion_and_bad_names_are_errors() {
        assert!(split("\"${A[*]}\"", &Env::default()).is_err());
        assert!(split("\"${1X}\"", &Env::default()).is_err());
        assert!(split("\"${A\"", &Env::default()).is_err());
    }

    #[test]
    fn a_lone_dollar_stays_a_dollar() {
        let s = split("\"a$\" \"$ b\"", &Env::default()).unwrap();
        assert_eq!(s.words[0].text, "a$");
        assert_eq!(s.words[1].text, "$ b");
    }
}
