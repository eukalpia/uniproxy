//! A site as YAML, and the check of its rules by those who will run them.

use std::fmt::Write;

use uniproxy_acl::cond::AclSet;
use uniproxy_import_base::diag::Diags;
use uniproxy_import_base::text::quote;
use uniproxy_rules::{Phase, Pos, RuleSet};

use crate::flow::{Action, RouteOut, Rule, SiteOut};

/// The lines of a site below its name, for the indent `ind`.
pub fn site(out: &mut String, ind: &str, site: &SiteOut, errors: &[(u16, String)]) {
    if site.unique_id {
        let _ = writeln!(out, "{ind}unique_id: {{format: \"%[uuid]\"}}");
    }
    if let Some(compress) = &site.compress {
        let _ = writeln!(out, "{ind}compress: {compress}");
    }
    if !errors.is_empty() {
        let _ = writeln!(out, "{ind}errors:");
        for (code, page) in errors {
            let _ = writeln!(out, "{ind}  {code}: {page}");
        }
    }
    if !site.acls.is_empty() {
        let _ = writeln!(out, "{ind}acls:");
        for (name, tests) in &site.acls {
            let tests: Vec<String> = tests.iter().map(|t| quote(t)).collect();
            let _ = writeln!(out, "{ind}  {}: [{}]", quote(name), tests.join(", "));
        }
    }
    rules(out, ind, "http_request", &site.request);
    rules(out, ind, "http_after_response", &site.after);
    let _ = writeln!(out, "{ind}routes:");
    site.routes.iter().for_each(|r| route(out, ind, r));
}

fn rules(out: &mut String, ind: &str, key: &str, all: &[Rule]) {
    if all.is_empty() {
        return;
    }
    let _ = writeln!(out, "{ind}{key}:");
    for rule in all {
        let _ = writeln!(out, "{ind}  - {}", quote(&rule.line()));
    }
}

pub fn route(out: &mut String, ind: &str, route: &RouteOut) {
    let mut lines = String::new();
    let below = "";
    if let Some(name) = &route.name {
        let _ = writeln!(lines, "name: {}\nby_name: only", quote(name));
    }
    if !route.cond.is_always() {
        let _ = writeln!(lines, "if: {}", quote(&route.cond.text()));
    }
    rules(&mut lines, below, "http_request", &route.request);
    for (key, value) in &route.more {
        let _ = writeln!(lines, "{key}: {value}");
    }
    match &route.action {
        Action::Keys(keys) => {
            for (key, value) in keys {
                let _ = writeln!(lines, "{key}: {value}");
            }
        }
        Action::Nothing => lines.push_str("files: /var/empty  # отвечает правило, до файлов дело не доходит\n"),
    }
    rules(&mut lines, below, "http_response", &route.response);
    rules(&mut lines, below, "http_after_response", &route.after);
    for (i, line) in lines.lines().enumerate() {
        let _ = writeln!(out, "{ind}  {} {line}", if i == 0 { "-" } else { " " });
    }
}

/// Tells of rules and conditions that UniProxy does not take, at the lines that they come from.
pub fn check(site: &SiteOut, diags: &mut Diags) {
    let mut acls = AclSet::new();
    let spot = site.request.first().map(|r| r.spot.clone()).or(site.routes.first().map(|r| r.spot.clone())).unwrap_or_default();
    for (name, tests) in &site.acls {
        for test in tests {
            if let Err(e) = acls.add_line(&format!("acl {name} {test}")) {
                spot.error(diags, format!("условие «{test}» не принимает UniProxy: {}", e.message));
            }
        }
    }
    let mut lists = vec![(&site.request, Phase::Request), (&site.after, Phase::AfterResponse)];
    for route in site.routes.iter().chain(&site.helpers) {
        lists.extend([(&route.request, Phase::Request), (&route.response, Phase::Response), (&route.after, Phase::AfterResponse)]);
        if !route.cond.is_always()
            && let Err(e) = acls.condition(&route.cond.text())
        {
            route.spot.error(diags, format!("условие «{}» не принимает UniProxy: {}", route.cond.text(), e.message));
        }
    }
    for (all, phase) in lists {
        for rule in all {
            let line = rule.line();
            if let Err(errors) = RuleSet::parse(&[(&line, Pos { file: String::new(), line: 1 })], &acls, phase) {
                let why = errors.first().map(|e| e.message.clone()).unwrap_or_default();
                rule.spot.error(diags, format!("правило «{line}» не принимает UniProxy: {why}"));
            }
        }
    }
}
