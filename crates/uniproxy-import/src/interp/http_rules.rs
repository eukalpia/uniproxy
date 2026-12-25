//! Правила `http-request` / `http-response`: нативные и переносимые как есть.

use super::cache::cache_ref;
use super::{CondSrc, Ctx, Proxy};
use crate::lexer::Word;
use crate::sections::Directive;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpAction {
    /// `redirect location` с абсолютным адресом: нативный маршрут. `text` — исходный текст правила,
    /// он нужен, если условие не переводится нативно и правило уходит в `http_request` как есть.
    Redirect {
        to: String,
        code: u16,
        text: String,
    },
    SetHeader {
        name: String,
        value: String,
    },
    DelHeader {
        name: String,
    },
    /// Правило, которое переносится в `http_request` (`response: false`) или `http_response`
    /// (`response: true`) без изменений. `text` — исходный текст без ключевого слова.
    Verbatim {
        response: bool,
        text: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRule {
    /// `true`, если правило из фронтенда (до выбора бэкенда), иначе из бэкенда.
    pub frontend: bool,
    /// Правило унаследовано из `defaults`, а не написано в секции.
    pub inherited: bool,
    pub action: HttpAction,
    pub cond: CondSrc,
    pub line: usize,
}

/// `http-request ...`. Нативно переводятся: `redirect location` с абсолютным адресом (фронтенд),
/// `set-header` / `del-header` без условия и с постоянным значением, `cache-use`.
/// Всё остальное уходит в `http_request` как есть: синтаксис проверяет UniProxy при сборке, ошибка даётся с номером строки.
pub(super) fn http_request(p: &mut Proxy, d: &Directive, cx: &mut Ctx<'_>, inherited: bool) {
    let line = d.line;
    let args = &d.words[1..];
    let Some(action) = args.first().map(|w| w.text.as_str()) else {
        cx.diags.error(line, "http-request: нужно действие");
        return;
    };
    let rest = &args[1..];
    let frontend = p.is_frontend();
    match action {
        "redirect" => {
            if frontend && let Some(rule) = native_redirect(rest, line, inherited, d) {
                p.http_rules.push(rule);
            } else {
                push_verbatim(p, d, false, inherited);
            }
        }
        "set-header" | "del-header" => {
            // A control character in a value would end the header line of the request: UniProxy refuses it.
            if let [_, value] = rest
                && value.text.chars().any(char::is_control)
            {
                cx.diags.error(line, "значение заголовка содержит управляющие символы");
                return;
            }
            let native = match (action, rest) {
                ("set-header", [n, v]) if !v.text.contains('%') => Some((n, Some(v.text.clone()))),
                ("del-header", [n]) => Some((n, None)),
                _ => None,
            };
            let name = native.as_ref().map(|(n, _)| n.text.to_ascii_lowercase());
            match (native, name) {
                (Some((_, value)), Some(name)) if valid_header_name(&name) && cx.lift.allows(&name) => {
                    let action = match value {
                        Some(v) => HttpAction::SetHeader { name, value: v },
                        None => HttpAction::DelHeader { name },
                    };
                    p.http_rules.push(HttpRule {
                        frontend,
                        inherited,
                        action,
                        cond: CondSrc::Always,
                        line,
                    });
                }
                _ => push_verbatim(p, d, false, inherited),
            }
        }
        "cache-use" => cache_ref(p, rest, line, cx, false),
        _ => push_verbatim(p, d, false, inherited),
    }
}

/// `http-response ...`: `cache-store` — ссылка на кеш, остальное переносится как есть.
pub(super) fn http_response(p: &mut Proxy, d: &Directive, cx: &mut Ctx<'_>, inherited: bool) {
    let args = &d.words[1..];
    match args.first().map(|w| w.text.as_str()) {
        Some("cache-store") => cache_ref(p, &args[1..], d.line, cx, true),
        _ => push_verbatim(p, d, true, inherited),
    }
}

fn push_verbatim(p: &mut Proxy, d: &Directive, response: bool, inherited: bool) {
    p.http_rules.push(HttpRule {
        frontend: p.is_frontend(),
        inherited,
        action: HttpAction::Verbatim {
            response,
            text: d.tail(1).to_string(),
        },
        cond: CondSrc::Always,
        line: d.line,
    });
}

/// A `redirect ...` line as the `http-request redirect ...` that does the same.
pub(super) fn as_http_request(d: &Directive) -> Directive {
    const HEAD: &str = "http-request ";
    let head = Word { text: HEAD.trim_end().to_string(), start: 0, end: HEAD.len() - 1 };
    let words = d.words.iter().map(|w| Word { text: w.text.clone(), start: w.start + HEAD.len(), end: w.end + HEAD.len() });
    Directive { line: d.line, words: std::iter::once(head).chain(words).collect(), src: format!("{HEAD}{}", d.src) }
}

/// `redirect location URL [code N] [if COND]` с абсолютным адресом. Иные формы — `None`:
/// они уходят в `http_request` как есть.
fn native_redirect(rest: &[Word], line: usize, inherited: bool, d: &Directive) -> Option<HttpRule> {
    let [kind, url, tail @ ..] = rest else {
        return None;
    };
    if !kind.is("location")
        || !(url.text.starts_with("http://") || url.text.starts_with("https://"))
        || url.text.contains('%')
    {
        return None;
    }
    let mut code = 302u16;
    let mut i = 0;
    let mut cond = CondSrc::Always;
    while i < tail.len() {
        match tail[i].text.as_str() {
            "code" => {
                let c = tail.get(i + 1)?;
                code = match c.text.parse::<u16>() {
                    Ok(n @ (301 | 302 | 303 | 307 | 308)) => n,
                    _ => return None,
                };
                i += 2;
            }
            "if" => {
                let c = &tail[i + 1..];
                if c.is_empty() {
                    return None;
                }
                cond = CondSrc::Words(c.to_vec(), line, false);
                break;
            }
            _ => return None,
        }
    }
    Some(HttpRule {
        frontend: true,
        inherited,
        action: HttpAction::Redirect {
            to: url.text.clone(),
            code,
            text: d.tail(1).to_string(),
        },
        cond,
        line,
    })
}

pub fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}
