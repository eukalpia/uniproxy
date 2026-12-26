//! Ошибки конфига с позицией и сборщик ошибок.

use std::fmt;

/// Ошибка конфига: файл, позиция (строка и колонка, с 1), сообщение и подсказка.
///
/// Вид вывода: `config.yaml:12:5: неизвестный ключ "helth" — может быть, "health"?`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    pub file: String,
    pub line: usize,
    pub col: usize,
    pub message: String,
    pub hint: Option<String>,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}:{}: {}",
            self.file, self.line, self.col, self.message
        )?;
        if let Some(hint) = &self.hint {
            write!(f, " — {hint}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ConfigError {}

/// Позиция в исходном тексте: строка и колонка, обе с 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Pos {
    pub line: usize,
    pub col: usize,
}

/// Сколько ошибок собираем. Дальше пишем одну строку-предупреждение и перестаём копить.
pub(crate) const MAX_ERRORS: usize = 1000;

/// Сборщик ошибок одного файла.
#[derive(Debug)]
pub(crate) struct Diags {
    file: String,
    list: Vec<ConfigError>,
    overflowed: bool,
}

impl Diags {
    /// The file name errors are reported against.
    pub(crate) fn file(&self) -> &str {
        &self.file
    }

    pub(crate) fn new(file: &str) -> Self {
        Diags {
            file: file.to_string(),
            list: Vec::new(),
            overflowed: false,
        }
    }

    pub(crate) fn err(&mut self, pos: Pos, message: impl Into<String>, hint: Option<String>) {
        if self.overflowed {
            return;
        }
        if self.list.len() >= MAX_ERRORS {
            self.overflowed = true;
            self.list.push(ConfigError {
                file: self.file.clone(),
                line: pos.line,
                col: pos.col,
                message: format!("слишком много ошибок, показаны первые {MAX_ERRORS}"),
                hint: None,
            });
            return;
        }
        self.list.push(ConfigError {
            file: self.file.clone(),
            line: pos.line,
            col: pos.col,
            message: message.into(),
            hint,
        });
    }

    /// An error about a place in another file than the document being read: a reference that
    /// names the file where the thing it refers to was written.
    pub(crate) fn err_in(&mut self, file: &str, pos: Pos, message: impl Into<String>, hint: Option<String>) {
        if self.overflowed {
            return;
        }
        self.list.push(ConfigError {
            file: file.to_string(),
            line: pos.line,
            col: pos.col,
            message: message.into(),
            hint,
        });
    }

    pub(crate) fn is_full(&self) -> bool {
        self.overflowed
    }

    pub(crate) fn has_errors(&self) -> bool {
        !self.list.is_empty()
    }

    /// Ошибки по возрастанию позиции; при равной позиции порядок появления.
    pub(crate) fn into_sorted(mut self) -> Vec<ConfigError> {
        self.list.sort_by_key(|e| (e.line, e.col));
        // (A mistake in a snippet is found wherever that is used.)
        let mut told = std::collections::HashSet::new();
        self.list.retain(|e| told.insert((e.file.clone(), e.line, e.col, e.message.clone())));
        self.list
    }
}

/// Текст «первое объявление» для подсказок о дубликатах.
pub(crate) fn first_at(pos: Pos) -> String {
    format!("первое объявление: {}:{}", pos.line, pos.col)
}
