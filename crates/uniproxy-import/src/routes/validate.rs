//! Проверка готового сайта тем же путём, что сервис: правила, ACL и `userlist`.

use crate::interp::{Ctx, Proxy};
use std::collections::HashSet;
use uniproxy_acl::cond::AclSet;
use uniproxy_config::model::{Action, RuleText, Site};
use uniproxy_rules::{Phase, Pos, RuleError, RuleSet, parse_sticks};

/// Проверка правил тем же путём, что сервис: ACL собираются `AclSet`, правила `RuleSet::parse`.
/// Ошибка идёт с номером строки haproxy.cfg (он же — номер строки правила в `RuleText`).
pub(super) fn validate_site(site: &Site, front: &Proxy, used: &[&Proxy], lists: &HashSet<String>, cx: &mut Ctx<'_>) {
    let mut acls = cx.acls.clone();
    for a in &site.acls {
        if let Err(e) = acls.add_line(&format!("acl {} {}", a.name, a.body.text)) {
            cx.diags
                .error(a.body.line, format!("acl {}: {}", a.name, e.message));
        }
    }
    check_rules(&site.http_request, Phase::Request, &acls, cx);
    check_rules(&site.http_response, Phase::Response, &acls, cx);
    check_rules(&site.http_after_response, Phase::AfterResponse, &acls, cx);
    for r in &site.routes {
        check_rules(&r.http_request, Phase::Request, &acls, cx);
        check_rules(&r.http_response, Phase::Response, &acls, cx);
        check_rules(&r.http_after_response, Phase::AfterResponse, &acls, cx);
    }
    for c in site.routes.iter().filter_map(|r| r.matcher.cond.as_ref()) {
        if let Err(e) = acls.condition(&c.text) {
            cx.diags.error(c.line, format!("условие «{}» не принимает UniProxy: {}", c.text, e.message));
        }
        check_auth(&c.text, c.line, lists, cx);
    }
    for c in used.iter().flat_map(|b| b.persist.conditions()).chain(&front.persist.force_be_switch) {
        if let Err(e) = acls.condition(&c.text) {
            cx.diags.error(c.line, format!("условие «{}» не принимает UniProxy: {}", c.text, e.message));
        }
        check_auth(&c.text, c.line, lists, cx);
    }
    for r in &site.routes {
        if let Action::Stats(page) = &r.action {
            for c in &page.admin {
                if let Err(e) = acls.condition(&c.text) {
                    cx.diags.error(c.line, format!("stats admin: условие «{}» не принимает UniProxy: {}", c.text, e.message));
                }
                check_auth(&c.text, c.line, lists, cx);
            }
        }
        if let Action::Proxy(p) = &r.action {
            report(&p.stick, parse_sticks(&positions(&p.stick), &acls).err(), cx);
            for s in &p.stick {
                check_auth(&s.text, s.line, lists, cx);
            }
        }
    }
    for a in &site.acls {
        check_auth(&a.body.text, a.body.line, lists, cx);
    }
    let all_rules = site.http_request.iter().chain(&site.http_response).chain(&site.http_after_response).chain(
        site.routes
            .iter()
            .flat_map(|r| r.http_request.iter().chain(&r.http_response).chain(&r.http_after_response)),
    );
    for r in all_rules {
        check_auth(&r.text, r.line, lists, cx);
    }
}

/// Rules that a finished site gets on top of its own.
pub(super) fn validate_more(site: &Site, rules: &[RuleText], lists: &HashSet<String>, cx: &mut Ctx<'_>) {
    let mut acls = cx.acls.clone();
    for a in &site.acls {
        if let Err(e) = acls.add_line(&format!("acl {} {}", a.name, a.body.text)) {
            cx.diags.error(a.body.line, format!("acl {}: {}", a.name, e.message));
        }
        check_auth(&a.body.text, a.body.line, lists, cx);
    }
    check_rules(rules, Phase::Request, &acls, cx);
    for r in rules {
        check_auth(&r.text, r.line, lists, cx);
    }
}

fn check_rules(texts: &[RuleText], phase: Phase, acls: &AclSet, cx: &mut Ctx<'_>) {
    report(texts, RuleSet::parse(&positions(texts), acls, phase).err(), cx);
}

fn positions(texts: &[RuleText]) -> Vec<(&str, Pos)> {
    texts.iter().map(|t| (t.text.as_str(), Pos { file: t.file.clone(), line: t.line as u32 })).collect()
}

fn report(texts: &[RuleText], errors: Option<Vec<RuleError>>, cx: &mut Ctx<'_>) {
    for e in errors.unwrap_or_default() {
        let text = texts.iter().find(|t| t.line as u32 == e.pos.line).map_or("", |t| t.text.as_str());
        cx.diags.error(e.pos.line as usize, format!("правило «{text}» не принимает UniProxy: {}", e.message));
    }
}

/// `http_auth(<список>)` должен ссылаться на объявленную секцию `userlist`.
pub(super) fn check_auth(text: &str, line: usize, lists: &HashSet<String>, cx: &mut Ctx<'_>) {
    let mut rest = text;
    while let Some(i) = rest.find("http_auth") {
        rest = &rest[i + "http_auth".len()..];
        let after = rest.strip_prefix("_group").unwrap_or(rest);
        if let Some(args) = after.strip_prefix('(')
            && let Some(end) = args.find(')')
        {
            let name = args[..end].trim();
            if !lists.contains(name) {
                cx.diags
                    .error(line, format!("секция userlist \"{name}\" не найдена"));
            }
        }
    }
}
