//! Разбиение строки конфига на слова по правилам HAProxy (`configuration.txt`, раздел 2.2).
//!
//! - Слова разделяются пробелами и табами, не защищёнными кавычками или обратным слешем.
//! - `#` вне кавычек и не экранированный начинает комментарий до конца строки.
//! - Одинарные кавычки: всё внутри буквально.
//! - Двойные кавычки: экранирование и `$` для переменных окружения. Переменные не подставляются,
//!   текст остаётся как есть, а слово помечается `env`.
//! - Продолжения строк обратным слешем в HAProxy нет, поэтому здесь тоже нет.

use std::iter::Peekable;
use std::str::Chars;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Word {
    pub text: String,
    /// Внутри двойных кавычек есть ссылка на переменную окружения (`"${VAR}"`).
    /// Переменная не подставлена, текст сохранён как есть.
    pub env: bool,
}

impl Word {
    pub fn is(&self, s: &str) -> bool {
        self.text == s
    }
}

/// Ошибка разбора строки: текст без номера строки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LexError(pub String);

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Normal,
    Single,
    Double,
}

pub fn split(line: &str) -> Result<Vec<Word>, LexError> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut env = false;
    let mut state = State::Normal;
    let mut chars = line.chars().peekable();

    while let Some(c) = chars.next() {
        match state {
            State::Normal => match c {
                ' ' | '\t' => finish(&mut words, &mut cur, &mut in_word, &mut env),
                '#' => break,
                '\'' => {
                    state = State::Single;
                    in_word = true;
                }
                '"' => {
                    state = State::Double;
                    in_word = true;
                }
                '\\' => {
                    in_word = true;
                    cur.push(escape(&mut chars)?);
                }
                _ => {
                    in_word = true;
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
                '$' => {
                    if let Some(&next) = chars.peek()
                        && (next == '{' || next == '_' || next.is_ascii_alphabetic())
                    {
                        env = true;
                    }
                    cur.push('$');
                }
                _ => cur.push(c),
            },
        }
    }

    if state != State::Normal {
        return Err(LexError("незакрытая кавычка".into()));
    }
    finish(&mut words, &mut cur, &mut in_word, &mut env);
    Ok(words)
}

fn finish(words: &mut Vec<Word>, cur: &mut String, in_word: &mut bool, env: &mut bool) {
    if *in_word {
        words.push(Word {
            text: std::mem::take(cur),
            env: *env,
        });
    }
    *in_word = false;
    *env = false;
}

/// Экранированный символ после `\`. Допустимы символы из таблицы HAProxy и `\xNN`.
fn escape(chars: &mut Peekable<Chars<'_>>) -> Result<char, LexError> {
    let Some(c) = chars.next() else {
        return Err(LexError("обратный слеш в конце строки".into()));
    };
    Ok(match c {
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        ' ' | '\t' | '#' | '\\' | '\'' | '"' | '$' => c,
        'x' => {
            let hi = chars.next().and_then(|h| h.to_digit(16));
            let lo = chars.next().and_then(|l| l.to_digit(16));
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
