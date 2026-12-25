//! Правила запросов и ответов: `http_request`, `http_response`, `acls`, заголовки.

use std::collections::HashMap;

use crate::error::{Diags, Pos, first_at};
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};
use crate::value;

use super::util::{LIST_MSG, block, fields, get, null_error, text};

const HEADER_RULE_KEYS: &[&str] = &["set", "remove"];

/// Список строк правил (`http_request`, `http_response`). Синтаксис проверяется позже, при
/// сборке сервиса; здесь — только форма и позиции.
pub(super) fn decode_rule_list(d: &mut Diags, node: &Node) -> Option<Vec<RuleText>> {
    let items = match &node.kind {
        Kind::Seq(items) => items,
        Kind::Invalid => return None,
        Kind::Null => {
            null_error(d, node);
            return None;
        }
        Kind::Scalar { .. } | Kind::Map(_) => {
            d.err(node.pos, LIST_MSG, Some("каждое правило — строка, например \"deny if { src 10.0.0.0/8 }\"".into()));
            return None;
        }
    };
    let mut out = Vec::new();
    for item in items {
        let Some(t) = text(d, item) else { continue };
        if t.trim().is_empty() {
            d.err(item.pos, "пустое правило", None);
            continue;
        }
        out.push(RuleText { text: t.to_string(), file: d.file().to_string(), line: item.pos.line, col: item.pos.col });
    }
    Some(out)
}

/// `acls`: блок имя → условие или список условий, из которых подходит любое. Каждое условие —
/// отдельная запись: одинаковые имена складываются, как строки `acl` в HAProxy.
pub(super) fn decode_acls(d: &mut Diags, node: &Node) -> Option<Vec<NamedText>> {
    let entries = block(d, node)?;
    let mut out = Vec::new();
    for e in entries {
        let name_ok = !e.key.is_empty()
            && e.key.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'));
        if !name_ok {
            d.err(e.key_pos, format!("неверное имя ACL \"{}\"", e.key), Some("допустимы буквы, цифры, _ - . :".into()));
            continue;
        }
        let one = std::slice::from_ref(&e.value);
        let bodies = match &e.value.kind {
            Kind::Seq(items) => items.as_slice(),
            _ => one,
        };
        if bodies.is_empty() {
            d.err(e.value.pos, format!("у ACL \"{}\" нет ни одного условия", e.key), None);
        }
        for body in bodies {
            let Some(t) = text(d, body) else { continue };
            out.push(NamedText {
                name: e.key.clone(),
                body: RuleText { text: t.to_string(), file: d.file().to_string(), line: body.pos.line, col: body.pos.col },
            });
        }
    }
    Some(out)
}

/// `if` или `unless` маршрута: одно из двух. Слово остаётся в тексте, как у других условий.
pub(super) fn decode_route_condition(d: &mut Diags, entries: &[Entry]) -> Option<Option<RuleText>> {
    let (word, e) = match (get(entries, "if"), get(entries, "unless")) {
        (None, None) => return Some(None),
        (Some(e), None) => ("if", e),
        (None, Some(e)) => ("unless", e),
        (Some(_), Some(e)) => {
            d.err(e.key_pos, "if и unless нельзя использовать вместе", Some("одно условие: { ... } !{ ... } || { ... }".into()));
            return None;
        }
    };
    let t = text(d, &e.value)?.trim();
    if t.is_empty() {
        d.err(e.value.pos, format!("{word}: условие пустое"), None);
        return None;
    }
    Some(Some(RuleText { text: format!("{word} {t}"), file: d.file().to_string(), line: e.value.pos.line, col: e.value.pos.col }))
}

/// Условия по заголовкам (`header`) или параметрам (`query`). `*` — наличие, иначе точное значение.
pub(super) fn decode_matchers(
    d: &mut Diags,
    entry: Option<&Entry>,
    is_header: bool,
) -> Option<Vec<(String, ValueMatch)>> {
    let Some(entry) = entry else {
        return Some(Vec::new());
    };
    let entries = block(d, &entry.value)?;
    let mut out: Vec<(String, ValueMatch)> = Vec::new();
    let mut seen: HashMap<String, Pos> = HashMap::new();
    for e in entries {
        let name = if is_header {
            match value::header_name(&e.key) {
                Ok(n) => n,
                Err(err) => {
                    d.err(e.key_pos, err.message, err.hint);
                    continue;
                }
            }
        } else {
            if e.key.is_empty()
                || e.key
                    .chars()
                    .any(|c| c.is_whitespace() || c == '=' || c == '&')
            {
                d.err(
                    e.key_pos,
                    format!("неверное имя параметра \"{}\"", e.key),
                    None,
                );
                continue;
            }
            e.key.clone()
        };
        if let Some(first) = seen.get(&name) {
            d.err(
                e.key_pos,
                format!("\"{name}\" уже указан"),
                Some(first_at(*first)),
            );
            continue;
        }
        seen.insert(name.clone(), e.key_pos);
        let Some(v) = text(d, &e.value) else { continue };
        let vm = if v == "*" {
            ValueMatch::Present
        } else {
            ValueMatch::Exact(v.to_string())
        };
        out.push((name, vm));
    }
    Some(out)
}

pub(super) fn decode_header_rules(d: &mut Diags, node: &Node) -> Option<HeaderRules> {
    let entries = fields(d, node, HEADER_RULE_KEYS)?;
    let mut rules = HeaderRules::default();
    if let Some(e) = get(entries, "set") {
        let pairs = block(d, &e.value);
        for pair in pairs.unwrap_or(&[]) {
            let name = match value::header_name(&pair.key) {
                Ok(n) => n,
                Err(err) => {
                    d.err(pair.key_pos, err.message, err.hint);
                    continue;
                }
            };
            if ["connection", "content-length", "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade"].contains(&name.as_str()) {
                d.err(pair.key_pos, format!("заголовок {name} пишет сам прокси: он говорит, где кончается сообщение и соединение"), None);
                continue;
            }
            let Some(v) = text(d, &pair.value) else {
                continue;
            };
            if v.chars().any(char::is_control) {
                d.err(
                    pair.value.pos,
                    "значение заголовка содержит недопустимые символы",
                    None,
                );
                continue;
            }
            rules.set.push((name, v.to_string()));
        }
    }
    if let Some(e) = get(entries, "remove") {
        match &e.value.kind {
            Kind::Seq(items) => {
                for item in items {
                    let Some(n) = text(d, item) else { continue };
                    match value::header_name(n) {
                        Ok(name) => rules.remove.push(name),
                        Err(err) => d.err(item.pos, err.message, err.hint),
                    }
                }
            }
            Kind::Invalid => {}
            Kind::Null => null_error(d, &e.value),
            _ => d.err(e.value.pos, LIST_MSG, None),
        }
    }
    Some(rules)
}
