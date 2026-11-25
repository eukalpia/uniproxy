//! Разбиение строки конфига на слова по правилам HAProxy (`configuration.txt`, раздел 2.2).
//!
//! - Слова разделяются пробелами и табами, не защищёнными кавычками или обратным слешем.
//! - `#` вне кавычек и не экранированный начинает комментарий до конца строки.
//! - Одинарные кавычки: всё внутри буквально.
//! - Двойные кавычки: экранирование и `$` для переменных окружения. Переменные не подставляются,
//!   текст остаётся как есть, а слово помечается `env`.
//! - Продолжения строк обратным слешем в HAProxy нет, поэтому здесь тоже нет.
//!
//! Каждое слово помнит свои байтовые границы в исходной строке: правила переносятся в UniProxy
//! как есть, без ключевого слова, и текст берётся из строки, а не собирается из слов.

use std::iter::Peekable;
use std::str::CharIndices;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Word {
    pub text: String,
    /// Внутри двойных кавычек есть ссылка на переменную окружения (`"${VAR}"`).
    /// Переменная не подставлена, текст сохранён как есть.
    pub env: bool,
    /// Байтовое начало слова в строке (с открывающей кавычкой, если она есть).
    pub start: usize,
    /// Байтовый конец слова в строке (не включительно).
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
    let mut start = 0;
    let mut state = State::Normal;
    let mut chars = line.char_indices().peekable();

    while let Some((i, c)) = chars.next() {
        match state {
            State::Normal => match c {
                ' ' | '\t' => finish(&mut words, &mut cur, &mut in_word, &mut env, start, i),
                '#' => {
                    finish(&mut words, &mut cur, &mut in_word, &mut env, start, i);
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
                '$' => {
                    if let Some(&(_, next)) = chars.peek()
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
    finish(
        &mut words,
        &mut cur,
        &mut in_word,
        &mut env,
        start,
        line.len(),
    );
    Ok(words)
}

fn begin(in_word: &mut bool, start: &mut usize, at: usize) {
    if !*in_word {
        *in_word = true;
        *start = at;
    }
}

fn finish(
    words: &mut Vec<Word>,
    cur: &mut String,
    in_word: &mut bool,
    env: &mut bool,
    start: usize,
    end: usize,
) {
    if *in_word {
        words.push(Word {
            text: std::mem::take(cur),
            env: *env,
            start,
            end,
        });
    }
    *in_word = false;
    *env = false;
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
