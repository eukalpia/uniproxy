//! Разбиение файла на секции HAProxy: `global`, `defaults`, `frontend`, `backend`, `listen`.
//!
//! Строки вне секций и директивы в неподдерживаемых секциях — ошибки. Тело неподдерживаемой
//! секции пропускается целиком: разбирать его нет смысла, и каждая строка дала бы шум.

use crate::diag::Diags;
use crate::lexer::{self, LexError, Word};
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Global,
    Defaults,
    Frontend,
    Backend,
    Listen,
    Userlist,
    Cache,
    Errors,
    Resolvers,
    /// `crt-store [NAME]`: certificate files for `crt "@NAME/..."` references.
    CrtStore,
    /// `acme NAME`: the ACME settings of the global `tls` block.
    Acme,
    /// `healthcheck NAME`: a named check for `server ... healthcheck NAME`.
    Healthcheck,
}

/// Строка директивы: слова и номер строки в файле.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directive {
    pub line: usize,
    pub words: Vec<Word>,
    /// Вся строка как в файле (нужна, чтобы взять исходный текст правила).
    pub src: String,
}

impl Directive {
    /// Исходный текст от слова `from` до конца директивы, без комментария и без
    /// лишних пробелов по краям. Пусто, если слов нет.
    pub fn tail(&self, from: usize) -> &str {
        match (self.words.get(from), self.words.last()) {
            (Some(a), Some(b)) => &self.src[a.start..b.end],
            _ => "",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub kind: Kind,
    pub name: Option<String>,
    pub from: Option<String>,
    pub line: usize,
    pub body: Vec<Directive>,
}

/// Секции, которые не переносятся. Их тело пропускается.
const UNSUPPORTED_SECTIONS: &[&str] = &[
    "peers",
    "program",
    "mailers",
    "ring",
    "log-forward",
    "fcgi-app",
    "traces",
    "log-profile",
];

pub fn parse(src: &str, diags: &mut Diags) -> Vec<Section> {
    let mut sections: Vec<Section> = Vec::new();
    let mut names: HashSet<String> = HashSet::new();
    let mut skipping = false;

    for (idx, raw) in src.lines().enumerate() {
        let line = idx + 1;
        let words = match lexer::split(raw) {
            Ok(words) => words,
            Err(LexError(msg)) => {
                diags.error(line, msg);
                continue;
            }
        };
        let Some(first) = words.first() else {
            continue;
        };
        let kw = first.text.as_str();
        if let Some(env) = words.iter().find(|w| w.env) {
            diags.warn(
                line,
                format!("переменная окружения в «{}» не подставлена: значение записано как есть, проверьте его", env.text),
            );
        }

        if kw.starts_with('.') {
            diags.error(
                line,
                format!(
                    "препроцессор HAProxy ({kw}) не поддерживается: результат зависит от окружения"
                ),
            );
            continue;
        }

        let header = match kw {
            "global" => Some(Kind::Global),
            "defaults" => Some(Kind::Defaults),
            "frontend" => Some(Kind::Frontend),
            "backend" => Some(Kind::Backend),
            "listen" => Some(Kind::Listen),
            "userlist" => Some(Kind::Userlist),
            "cache" => Some(Kind::Cache),
            "http-errors" => Some(Kind::Errors),
            "resolvers" => Some(Kind::Resolvers),
            "crt-store" => Some(Kind::CrtStore),
            "acme" => Some(Kind::Acme),
            "healthcheck" => Some(Kind::Healthcheck),
            _ => None,
        };

        if let Some(kind) = header {
            skipping = false;
            let (name, from) = header_args(kind, &words[1..], line, diags);
            // A store, an ACME section and a healthcheck have names of their own.
            let key = match kind {
                Kind::CrtStore | Kind::Acme | Kind::Healthcheck => name.as_ref().map(|n| format!("{}:{n}", kind_word(kind))),
                _ => name.clone(),
            };
            if let Some(n) = &key
                && kind != Kind::Global
                && !names.insert(n.clone())
            {
                let what = if kind == Kind::Defaults {
                    "defaults"
                } else {
                    "секции"
                };
                diags.error(line, format!("имя {what} \"{n}\" уже используется"));
            }
            sections.push(Section {
                kind,
                name,
                from,
                line,
                body: Vec::new(),
            });
            continue;
        }

        if UNSUPPORTED_SECTIONS.contains(&kw) {
            diags.error(
                line,
                format!("секция \"{kw}\" не поддерживается: UniProxy не переносит её"),
            );
            skipping = true;
            continue;
        }

        if skipping {
            continue;
        }
        match sections.last_mut() {
            Some(section) => section.body.push(Directive {
                line,
                words,
                src: raw.to_string(),
            }),
            None => diags.error(line, format!("директива \"{kw}\" вне секции")),
        }
    }
    sections
}

/// Аргументы заголовка: `NAME [from DEFAULTS]` для proxy, `[NAME] [from DEFAULTS]` для defaults.
fn header_args(
    kind: Kind,
    args: &[Word],
    line: usize,
    diags: &mut Diags,
) -> (Option<String>, Option<String>) {
    let texts: Vec<&str> = args.iter().map(|w| w.text.as_str()).collect();
    let (name, rest): (Option<&str>, &[&str]) = match texts.first() {
        Some(&"from") | None => (None, &texts[..]),
        Some(&n) => (Some(n), &texts[1..]),
    };

    let from = match rest {
        [] => None,
        ["from", source] => Some((*source).to_string()),
        _ => {
            diags.error(
                line,
                format!("неожиданные аргументы у секции: {}", rest.join(" ")),
            );
            None
        }
    };

    if kind == Kind::Global {
        if !texts.is_empty() {
            diags.error(line, "секция global не принимает аргументов");
        }
        return (None, None);
    }

    let name = match (kind, name) {
        (Kind::Defaults | Kind::CrtStore, n) => n.map(str::to_string),
        (_, Some(n)) => Some(n.to_string()),
        (_, None) => {
            diags.error(line, "у секции нет имени");
            None
        }
    };
    if let Some(n) = &name
        && !valid_proxy_name(n)
    {
        diags.error(
            line,
            format!("недопустимое имя \"{n}\": буквы, цифры, «-», «_», «.», «:»"),
        );
    }
    (name, from)
}

fn kind_word(kind: Kind) -> &'static str {
    match kind {
        Kind::CrtStore => "crt-store",
        Kind::Acme => "acme",
        Kind::Healthcheck => "healthcheck",
        _ => "",
    }
}

fn valid_proxy_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
}
