//! Правила сайта: текст, порядок относительно заголовков, ACL, на которые они ссылаются.

use crate::cond::{self, Dnf, Prim};
use crate::diag::Diags;
use crate::env::Env;
use crate::extras::{CacheDef, SRC_FILE};
use crate::interp::{AclDef, CondSrc, Ctx, HttpAction, HttpRule, Proxy, UseRule};
use crate::lexer;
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

/// Правила одной стороны (`response` — для ответа), которые переносятся как есть, в порядке.
pub(super) fn verbatim_texts(rules: &[&HttpRule], response: bool) -> Vec<RuleText> {
    rules
        .iter()
        .filter_map(|r| match &r.action {
            HttpAction::Verbatim {
                response: rsp,
                text,
            } if *rsp == response => Some(rule_text(text, r.line)),
            _ => None,
        })
        .collect()
}

/// The rule `text`, where the term `holds` is true as well. `fails` is the same term turned round.
pub(super) fn with_condition(text: &str, holds: &str, fails: &str) -> String {
    let (head, expr) = match cond::of_rule(text) {
        (_, None) => return format!("{text} if {holds}"),
        // Not (what is there, or the other).
        (_, Some(("unless", _))) => return format!("{text} || {fails}"),
        (head, Some((_, expr))) => (head, expr),
    };
    let words = lexer::split(expr, &Env::default()).map(|s| s.words).unwrap_or_default();
    let (mut out, mut done) = (format!("{head} if "), 0);
    for last in cond::alternatives(&words).filter_map(|group| group.last()) {
        out += &format!("{} {holds}", &expr[done..last.end]);
        done = last.end;
    }
    out
}

/// What says that an `allow` has held.
const ALLOWED: &str = "txn.uniproxy.allowed";

/// The request rules of a section, for a list that goes on after them. In HAProxy `allow` ends the rules
/// of its section only: the login of a statistics page and `option forwardfor` come after them all the
/// same. In one list with those it would end them too, so here the rules behind an `allow` look whether
/// it has held.
pub(super) fn that_end_with_themselves(mut rules: Vec<RuleText>) -> Vec<RuleText> {
    // The condition of an `allow`, which may be none.
    let allow = |r: &RuleText| r.text.strip_prefix("allow").filter(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace)).map(|rest| rest.trim().to_owned());
    if let Some(always) = rules.iter().position(|r| allow(r).is_some_and(|cond| cond.is_empty())) {
        rules.truncate(always);
    }
    while rules.last().is_some_and(|r| allow(r).is_some()) {
        rules.pop();
    }
    let has_held = format!("{{ var({ALLOWED}) -m bool }}");
    let mut behind = false;
    for r in &mut rules {
        if let Some(cond) = allow(r) {
            r.text = format!("set-var({ALLOWED}) bool(true) {cond}");
            behind = true;
        } else if behind {
            r.text = with_condition(&r.text, &format!("!{has_held}"), &has_held);
        }
    }
    rules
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
            HttpAction::Verbatim { text, .. } => {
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

/// `cache-use` answers a hit where it stands, so in HAProxy the request rules after it do not run for
/// a hit. UniProxy runs the rules of the site and of the route before its cache, so a hit meets all of
/// them. What that changes is said here, one warning per rule; nothing of it is refused.
pub(super) fn cache_use_order(p: &Proxy, used: &[&Proxy], caches: &HashMap<String, CacheDef>, cx: &mut Ctx<'_>) {
    let frontend = p.http_rules.iter().filter(|r| r.frontend);
    let backend = used.iter().flat_map(|b| b.http_rules.iter().filter(|r| !r.frontend));
    // A `cache-use` of the frontend comes before every backend rule; one of a backend before the rules
    // of that backend that follow it.
    for cache in p.cache_refs.iter().filter(|c| !c.store) {
        let vary = caches.get(&cache.name).is_some_and(|c| c.vary);
        let after = frontend.clone().filter(|r| r.line > cache.line).chain(backend.clone());
        for r in after {
            say(r, cache.line, vary, cx);
        }
    }
    for b in used {
        for cache in b.cache_refs.iter().filter(|c| !c.store) {
            let vary = caches.get(&cache.name).is_some_and(|c| c.vary);
            for r in b.http_rules.iter().filter(|r| !r.frontend && r.line > cache.line) {
                say(r, cache.line, vary, cx);
            }
        }
    }
}

fn say(r: &HttpRule, cache_line: usize, vary: bool, cx: &mut Ctx<'_>) {
    if let Some(why) = cache_effect(r, vary) {
        cx.diags.warn(r.line, format!("правило после cache-use (строка {cache_line}): {why}"));
    }
}

/// What a request rule changes for a request that a cache answers. `None`: nothing it can see.
fn cache_effect(r: &HttpRule, vary: bool) -> Option<&'static str> {
    const STOPS: &str = "останавливает или отвечает запросу; в HAProxy попадание в кеш этого правила не видит, здесь видит: строже, чем в HAProxy";
    const KEY: &str = "меняет адрес, метод или Host: ключ кеша в UniProxy считается после этого правила, в HAProxy — до него";
    const HEADERS: &str = "меняет заголовки, которые кеш читает (process-vary on): ключ может отличаться";
    let word = match &r.action {
        HttpAction::Redirect { .. } => "redirect",
        HttpAction::SetHeader { name, .. } | HttpAction::DelHeader { name } => {
            return if name == "host" { Some(KEY) } else if vary { Some(HEADERS) } else { None };
        }
        HttpAction::Verbatim { response: true, .. } => return None,
        HttpAction::Verbatim { text, response: false } => {
            let mut words = text.split_whitespace();
            let first = words.next().unwrap_or("");
            if first.ends_with("-header") || first.ends_with("-headers-bin") {
                let host = words.next().is_some_and(|n| n.eq_ignore_ascii_case("host"));
                return if host { Some(KEY) } else if vary { Some(HEADERS) } else { None };
            }
            first
        }
    };
    match word {
        "deny" | "redirect" | "return" | "auth" | "tarpit" | "silent-drop" => Some(STOPS),
        // A hit is counted here, and HAProxy never counts it: the limits see more requests.
        w if w.starts_with("track-sc") => Some("считает и ответы из кеша: счётчики (stick-table) растут быстрее, чем в HAProxy"),
        "set-path" | "set-pathq" | "set-query" | "set-uri" | "set-method" | "replace-path" | "replace-pathq" | "replace-query" | "replace-uri" | "normalize-uri" => Some(KEY),
        _ => None,
    }
}

/// Условие правила, разобранное нативно: `None`, если есть ошибка и правило должно остаться в
/// `http_request`. Предупреждения успешного разбора переносятся в `cx.diags`.
pub(super) fn silent_dnf(cond: &CondSrc, p: &Proxy, cx: &mut Ctx<'_>) -> Option<Dnf> {
    let mut tmp = Diags::new();
    let mut tcx = Ctx {
        h1_case: Default::default(),
        origins: Default::default(),
        tracked: Default::default(),
        dns: Default::default(),
        diags: &mut tmp,
        base_dir: cx.base_dir,
        acls: cx.acls.clone(),
        unix_bind: Default::default(),
        tls_defaults: Default::default(),
        socks4: cx.socks4,
        lift: cx.lift.clone(),
    };
    let dnf = rule_dnf(cond, p, &mut tcx)?;
    if tmp.has_errors() {
        None
    } else {
        cx.diags.extend(tmp);
        Some(dnf)
    }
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

/// Adds the ACLs that `texts` name to those of a site. They are rules of another section, whose ACLs are
/// `source`: one that the site has with another meaning is an error.
pub(super) fn add_acls(acls: &mut Vec<NamedText>, texts: &[&str], source: &[AclDef], cx: &mut Ctx<'_>) {
    let more = select_acls(texts, &[source], cx);
    for lines in more.chunk_by(|a, b| a.name == b.name) {
        let name = &lines[0].name;
        let there: Vec<&str> = acls.iter().filter(|a| a.name == *name).map(|a| a.body.text.as_str()).collect();
        if there.is_empty() {
            acls.extend_from_slice(lines);
        } else if !there.iter().copied().eq(lines.iter().map(|a| a.body.text.as_str())) {
            cx.diags.error(
                lines[0].body.line,
                format!("acl {name}: у фронтенда без TLS и у фронтенда с TLS это разные условия, а у сайта UniProxy они общие: переименуйте одно"),
            );
        }
    }
}

pub(super) fn rule_dnf(cond: &CondSrc, p: &Proxy, cx: &mut Ctx<'_>) -> Option<Dnf> {
    match cond {
        CondSrc::Always => Some(vec![Vec::new()]),
        CondSrc::Words(_, line, true) => {
            cx.diags.error(*line, "unless (отрицание условия) не переносится: UniProxy не умеет «кроме»");
            None
        }
        CondSrc::Words(words, line, false) => cond::resolve(words, &p.acls, cx, *line),
        CondSrc::Prims(dnf, _) => Some(dnf.clone()),
    }
}

/// То же для `use_backend`: чего нет среди матчеров маршрута, идёт в его `if` или `unless`.
pub(super) fn route_dnf(rule: &UseRule, p: &Proxy, cx: &mut Ctx<'_>) -> Option<Dnf> {
    match &rule.cond {
        CondSrc::Words(_, _, true) => {
            let text = rule.text.strip_prefix("unless").unwrap_or(&rule.text).trim();
            Some(vec![vec![Prim::Unless(text.to_string())]])
        }
        CondSrc::Words(words, line, false) => cond::resolve_route(words, &p.acls, cx, *line),
        other => rule_dnf(other, p, cx),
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
            } = &r.action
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

#[cfg(test)]
mod tests {
    use super::{rule_text, that_end_with_themselves, with_condition};

    #[test]
    fn a_condition_is_added_to_every_kind_of_rule() {
        for (rule, expected) in [
            ("connection reject", "connection reject if { fe_name http }"),
            ("connection reject if bad", "connection reject if bad { fe_name http }"),
            ("connection reject if bad !ok || { src 10.0.0.1 } or worse", "connection reject if bad !ok { fe_name http } || { src 10.0.0.1 } { fe_name http } or worse { fe_name http }"),
            ("connection reject unless ok || { src 10.0.0.1 }", "connection reject unless ok || { src 10.0.0.1 } || !{ fe_name http }"),
            // What stands in quotes or in braces is no condition, and stays as it is written.
            ("return string \"ask  if you\\tcan || not\"", "return string \"ask  if you\\tcan || not\" if { fe_name http }"),
            ("deny\tif { path or || } ||\tbad", "deny if { path or || } { fe_name http } ||\tbad { fe_name http }"),
        ] {
            assert_eq!(with_condition(rule, "{ fe_name http }", "!{ fe_name http }"), expected);
        }
    }

    #[test]
    fn an_allow_ends_the_rules_of_its_section_and_nothing_after_them() {
        let of = |rules: &[&str]| that_end_with_themselves(rules.iter().map(|r| rule_text(r, 1)).collect()).into_iter().map(|r| r.text).collect::<Vec<_>>();
        assert_eq!(of(&["deny if bad", "allow"]), ["deny if bad"]);
        assert_eq!(of(&["allow", "deny"]), [""; 0]);
        assert_eq!(of(&["deny if bad", "allow if a", "allow unless b"]), ["deny if bad"]);
        assert_eq!(
            of(&["set-header X-A 1", "allow if a || b", "deny", "deny unless c"]),
            [
                "set-header X-A 1",
                "set-var(txn.uniproxy.allowed) bool(true) if a || b",
                "deny if !{ var(txn.uniproxy.allowed) -m bool }",
                "deny unless c || { var(txn.uniproxy.allowed) -m bool }",
            ]
        );
    }
}
