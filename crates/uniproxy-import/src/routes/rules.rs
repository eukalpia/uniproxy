//! Правила сайта: текст, порядок относительно заголовков, ACL, на которые они ссылаются.

use crate::cond::{self, Dnf};
use crate::diag::Diags;
use crate::extras::SRC_FILE;
use crate::interp::{AclDef, CondSrc, Ctx, HttpAction, HttpRule, Proxy};
use std::collections::HashSet;
use uniproxy_config::model::{NamedText, RuleText};

/// Текст правила, которое уйдёт в `http_request` / `http_response` сайта или маршрута.
pub(super) fn rule_text(text: &str, line: usize) -> RuleText {
    RuleText {
        text: text.to_string(),
        file: SRC_FILE.to_string(),
        line,
        col: 1,
    }
}

/// Правило `deny` с условием `sc_http_req_rate` (его переводит `rate_of`), а не «как есть».
pub(super) fn is_rate(r: &HttpRule, acls: &[AclDef]) -> bool {
    match (&r.action, &r.cond) {
        (HttpAction::Deny { .. }, CondSrc::Words(words, _)) => {
            r.frontend && cond::deny_threshold(words, acls).is_ok()
        }
        _ => false,
    }
}

/// Правила одной стороны (`response` — для ответа), которые переносятся как есть, в порядке.
pub(super) fn verbatim_texts(rules: &[&HttpRule], acls: &[AclDef], response: bool) -> Vec<RuleText> {
    rules
        .iter()
        .filter_map(|r| match &r.action {
            HttpAction::Verbatim {
                response: rsp,
                text,
            } if *rsp == response => Some(rule_text(text, r.line)),
            HttpAction::Deny { text } if !response && !is_rate(r, acls) => {
                Some(rule_text(text, r.line))
            }
            _ => None,
        })
        .collect()
}

/// Есть ли в тексте правила слово `name` (без учёта регистра): признак, что правило трогает заголовок.
pub(super) fn mentions(text: &str, name: &str) -> bool {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        .any(|t| t.eq_ignore_ascii_case(name))
}

/// Порядок `set-header` / `del-header` относительно правил, которые переносятся как есть. Нативные
/// заголовки UniProxy применяет к запросу после правил; если правило раньше трогает тот же заголовок,
/// порядок совпадает. Если правило стоит после и трогает заголовок — порядок не сохранить: ошибка.
pub(super) fn header_order(rules: &[&HttpRule], cx: &mut Ctx<'_>) {
    let mut native: Vec<&str> = Vec::new();
    for r in rules {
        match &r.action {
            HttpAction::SetHeader { name, .. } | HttpAction::DelHeader { name } => {
                native.push(name)
            }
            HttpAction::Verbatim { text, .. } | HttpAction::Deny { text } => {
                if let Some(h) = native.iter().find(|h| mentions(text, h)) {
                    cx.diags.error(
                        r.line,
                        format!("правило трогает заголовок {h}, который выше задан set-header/del-header: UniProxy применяет их в другом порядке"),
                    );
                }
            }
            HttpAction::Redirect { .. } => {}
        }
    }
}

/// Условие правила, разобранное без вывода диагностик: `None`, если нативно не переводится.
pub(super) fn silent_dnf(cond: &CondSrc, p: &Proxy, cx: &Ctx<'_>) -> Option<Dnf> {
    let mut tmp = Diags::new();
    let mut tcx = Ctx {
        diags: &mut tmp,
        base_dir: cx.base_dir,
    };
    let dnf = rule_dnf(cond, p, &mut tcx)?;
    if tmp.has_errors() { None } else { Some(dnf) }
}

/// ACL, которые нужны правилам сайта: строки `acl` фронтенда и бэкендов маршрутов, на которые
/// ссылаются перенесённые правила. Одно имя — одно условие: разные тела с одним именем — ошибка.
pub(super) fn select_acls(texts: &[&str], sources: &[&[AclDef]], cx: &mut Ctx<'_>) -> Vec<NamedText> {
    let refs: HashSet<&str> = texts
        .iter()
        .flat_map(|t| {
            t.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':')))
        })
        .filter(|t| !t.is_empty())
        .collect();
    let all: Vec<&AclDef> = sources.iter().flat_map(|s| s.iter()).collect();
    let mut out = Vec::new();
    let mut done: HashSet<&str> = HashSet::new();
    for def in &all {
        if !refs.contains(def.name.as_str()) || !done.insert(def.name.as_str()) {
            continue;
        }
        let mut bodies: Vec<&AclDef> = Vec::new();
        for d in all.iter().filter(|d| d.name == def.name) {
            if !bodies.iter().any(|b| b.body == d.body) {
                bodies.push(d);
            }
        }
        if let [_, second, ..] = bodies.as_slice() {
            cx.diags.error(
                second.line,
                format!("acl {}: строки с одним именем и разным условием дают OR, а UniProxy держит одно условие на имя", def.name),
            );
            continue;
        }
        out.push(NamedText {
            name: def.name.clone(),
            body: rule_text(&def.body, def.line),
        });
    }
    out
}

pub(super) fn rule_dnf(cond: &CondSrc, p: &Proxy, cx: &mut Ctx<'_>) -> Option<Dnf> {
    match cond {
        CondSrc::Always => Some(vec![Vec::new()]),
        CondSrc::Words(words, line) => cond::resolve(words, &p.acls, cx, *line),
        CondSrc::Prims(dnf, _) => Some(dnf.clone()),
    }
}
