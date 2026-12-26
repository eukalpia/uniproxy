//! Разбиение файла на секции HAProxy: `global`, `defaults`, `frontend`, `backend`, `listen`.
//!
//! Строки вне секций и директивы в неподдерживаемых секциях — ошибки. Тело неподдерживаемой
//! секции пропускается целиком: разбирать его нет смысла, и каждая строка дала бы шум.

use crate::diag::Diags;
use uniproxy_import_base::refused::Line;
use crate::env::{self, Env};
use crate::lexer::{self, LexError, Word};
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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
    /// `fcgi-app NAME`: a FastCGI application for `use-fcgi-app NAME`.
    FcgiApp,
    /// `ring NAME`: a buffer of the log, with the servers that get its lines.
    Ring,
    /// `log-forward NAME`: receives syslog and writes it to log targets.
    LogForward,
    /// `log-profile NAME`: what the log lines of a section say, by step.
    LogProfile,
    Loggers,
    /// `mailers NAME`: the SMTP servers that e-mail alerts go to.
    Mailers,
    /// `peers NAME`: stick tables that machines keep the same.
    Peers,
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

/// The lines of the file, for the look-up of a word that UniProxy has not taken.
pub fn lines(sections: &[Section]) -> Vec<Line<'_>> {
    sections
        .iter()
        .flat_map(|s| {
            let name = s.name.iter().map(|n| Line { line: s.line, words: vec![n.as_str()], no_keyword: true, ..Line::default() });
            let body = s.body.iter().map(|d| Line {
                line: d.line,
                words: d.words.iter().map(|w| w.text.as_str()).collect(),
                tails: (1..d.words.len()).map(|from| d.tail(from)).collect(),
                no_keyword: false,
            });
            name.chain(body)
        })
        .collect()
}

/// Секции, которые не переносятся. Их тело пропускается.
const UNSUPPORTED_SECTIONS: &[&str] = &[
    "program",
    "traces",
];

/// The sections, and the variables as they are at the end: other files are read with these.
pub fn parse(src: &str, diags: &mut Diags) -> (Vec<Section>, Env) {
    let mut sections: Vec<Section> = Vec::new();
    let mut names: HashSet<(Kind, String)> = HashSet::new();
    let mut skipping = false;
    // HAProxy expands `${VAR}` while it reads the file, so global `setenv` and friends apply to
    // the lines after them.
    let mut environment = Env::from_process();

    for (idx, raw) in src.lines().enumerate() {
        let line = idx + 1;
        let split = match lexer::split(raw, &environment) {
            Ok(split) => split,
            Err(LexError(msg)) => {
                diags.error(line, msg);
                continue;
            }
        };
        for name in &split.undefined {
            diags.warn(line, format!("переменная окружения \"{name}\" не задана: подставлена пустая строка"));
        }
        let words = split.words;
        let Some(first) = words.first() else {
            continue;
        };
        let kw = first.text.as_str();
        let in_global = sections.last().is_some_and(|s| s.kind == Kind::Global);
        if in_global && is_env_directive(kw) {
            apply_env_directive(kw, &words, &mut environment, line, diags);
            continue;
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
            "fcgi-app" => Some(Kind::FcgiApp),
            "ring" => Some(Kind::Ring),
            "log-forward" => Some(Kind::LogForward),
            "log-profile" => Some(Kind::LogProfile),
            "loggers" => Some(Kind::Loggers),
            "mailers" => Some(Kind::Mailers),
            "peers" => Some(Kind::Peers),
            _ => None,
        };

        if let Some(kind) = header {
            skipping = false;
            let (name, from) = header_args(kind, &words[1..], line, diags);
            // Sections of different kinds may share a name; a frontend and its backend often do. A
            // `listen` is both of these.
            let spaces = match kind {
                Kind::Global => &[][..],
                Kind::Listen => &[Kind::Frontend, Kind::Backend],
                _ => std::slice::from_ref(&kind),
            };
            if let Some(n) = &name
                && spaces.iter().filter(|k| !names.insert((**k, n.clone()))).count() > 0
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
                src: split.src,
            }),
            None => diags.error(line, format!("директива \"{kw}\" вне секции")),
        }
    }
    (sections, environment)
}

fn is_env_directive(kw: &str) -> bool {
    matches!(kw, "setenv" | "presetenv" | "unsetenv" | "resetenv")
}

/// `setenv NAME VALUE`, `presetenv NAME VALUE`, `unsetenv [NAME ...]`, `resetenv [NAME ...]`.
fn apply_env_directive(kw: &str, words: &[Word], environment: &mut Env, line: usize, diags: &mut Diags) {
    let args = &words[1..];
    match kw {
        "setenv" | "presetenv" => {
            let [name, value] = args else {
                diags.error(line, format!("{kw}: нужны имя и значение"));
                return;
            };
            if !env::valid_name(&name.text) {
                diags.error(line, format!("{kw}: неверное имя переменной \"{}\"", name.text));
                return;
            }
            let set = if kw == "setenv" {
                environment.set(&name.text, &value.text)
            } else {
                environment.preset(&name.text, &value.text)
            };
            if let Err(msg) = set {
                diags.error(line, format!("{kw} {}: {msg}", name.text));
            }
        }
        "unsetenv" | "resetenv" => {
            let names: Vec<&str> = args.iter().map(|w| w.text.as_str()).collect();
            if let Some(bad) = names.iter().find(|n| !env::valid_name(n)) {
                diags.error(line, format!("{kw}: неверное имя переменной \"{bad}\""));
                return;
            }
            if kw == "unsetenv" {
                names.iter().for_each(|n| environment.unset(n));
            } else {
                environment.reset(&names);
            }
        }
        _ => {}
    }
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

fn valid_proxy_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
}
