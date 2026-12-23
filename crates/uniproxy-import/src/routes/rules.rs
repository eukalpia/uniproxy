//! Правила сайта: текст, порядок относительно заголовков, ACL, на которые они ссылаются.

use crate::cond::{self, Dnf};
use crate::diag::Diags;
use crate::extras::SRC_FILE;
use crate::interp::{AclDef, CondSrc, Ctx, HttpAction, HttpRule, Proxy};
use std::collections::{HashMap, HashSet};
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
        acls: cx.acls.clone(),
        unix_bind: Default::default(),
        tls_defaults: Default::default(),
    };
    let dnf = rule_dnf(cond, p, &mut tcx)?;
    if tmp.has_errors() { None } else { Some(dnf) }
}

/// ACL, которые нужны правилам сайта: строки `acl` фронтенда и бэкендов маршрутов, на которые
/// ссылаются перенесённые правила. Несколько строк с одним именем — «или», как в HAProxy.
pub(super) fn select_acls(texts: &[&str], sources: &[&[AclDef]], cx: &mut Ctx<'_>) -> Vec<NamedText> {
    let refs: HashSet<&str> = texts
        .iter()
        .flat_map(|t| {
            t.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':')))
        })
        .filter(|t| !t.is_empty())
        .collect();
    let mut out = Vec::new();
    // Lines of a section with one name make one ACL. Sections have ACLs of their own, a site has
    // one set: where a name means different things, neither can be chosen.
    let mut done: HashMap<&str, Vec<&str>> = HashMap::new();
    for source in sources {
        let mut own: Vec<(&str, Vec<&AclDef>)> = Vec::new();
        for def in source.iter().filter(|d| refs.contains(d.name.as_str())) {
            match own.iter_mut().find(|(name, _)| *name == def.name) {
                Some((_, defs)) => defs.push(def),
                None => own.push((&def.name, vec![def])),
            }
        }
        for (name, defs) in own {
            let bodies: Vec<&str> = defs.iter().map(|d| d.body.as_str()).collect();
            match done.get(name) {
                Some(first) if *first == bodies => {}
                Some(_) => cx.diags.error(
                    defs[0].line,
                    format!("acl {name}: во фронтенде и бэкенде (или в двух бэкендах) это разные условия, а у сайта UniProxy они общие: переименуйте одно"),
                ),
                None => {
                    out.extend(defs.iter().map(|d| NamedText { name: name.to_string(), body: rule_text(&d.body, d.line) }));
                    done.insert(name, bodies);
                }
            }
        }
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

pub(super) fn check_front_native(front_rules: &[&HttpRule], used: &[&Proxy], cx: &mut Ctx<'_>) {

    // UniProxy applies the frontend set-header/del-header after all rules, HAProxy applies them in order.
    // A backend rule that touches such a header would give a different result.
    let front_native: Vec<&str> = front_rules
        .iter()
        .filter_map(|r| match &r.action {
            HttpAction::SetHeader { name, .. } | HttpAction::DelHeader { name } => {
                Some(name.as_str())
            }
            _ => None,
        })
        .collect();
    for b in used {
        for r in b.http_rules.iter().filter(|r| !r.frontend) {
            if let HttpAction::Verbatim {
                text,
                response: false,
            }
            | HttpAction::Deny { text } = &r.action
                && let Some(h) = front_native.iter().find(|h| mentions(text, h))
            {
                cx.diags.error(
                    r.line,
                    format!("правило бэкенда трогает заголовок {h}, который задан set-header/del-header фронтенда: UniProxy применяет его после правил бэкенда, порядок не сохранить"),
                );
            }
        }
    }

}
