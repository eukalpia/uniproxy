//! Header rules, rule lists and ACL blocks of a site, as written in YAML.

use super::quote;
use std::collections::HashMap;
use std::fmt::Write;
use uniproxy_config::model::{HeaderRules, NamedText, RuleText};

pub(super) fn headers(h: &HeaderRules) -> Option<String> {
    if h.set.is_empty() && h.remove.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    if !h.set.is_empty() {
        let items: Vec<String> = h
            .set
            .iter()
            .map(|(k, v)| format!("{}: {}", quote(k), quote(v)))
            .collect();
        parts.push(format!("set: {{{}}}", items.join(", ")));
    }
    if !h.remove.is_empty() {
        let items: Vec<String> = h.remove.iter().map(|k| quote(k)).collect();
        parts.push(format!("remove: [{}]", items.join(", ")));
    }
    Some(format!("{{{}}}", parts.join(", ")))
}

pub(super) fn rule_list(out: &mut String, indent: &str, key: &str, items: &[RuleText]) {
    if items.is_empty() {
        return;
    }
    let _ = writeln!(out, "{indent}{key}:");
    for r in items {
        let _ = writeln!(out, "{indent}  - {}", quote(&r.text));
    }
}

/// `acls: { имя: тело }` блоком, с именем в кавычках.
pub(super) fn acl_block(out: &mut String, indent: &str, acls: &[NamedText]) {
    if acls.is_empty() {
        return;
    }
    let _ = writeln!(out, "{indent}acls:");
    // Lines of one name are alternatives, wherever they stand, and one key here.
    let mut places: HashMap<&str, usize> = HashMap::new();
    let mut all: Vec<(&str, Vec<String>)> = Vec::new();
    for a in acls {
        let place = *places.entry(&a.name).or_insert(all.len());
        if place == all.len() {
            all.push((&a.name, Vec::new()));
        }
        all[place].1.push(quote(&a.body.text));
    }
    for (name, bodies) in all {
        let _ = match bodies.as_slice() {
            [one] => writeln!(out, "{indent}  {}: {one}", quote(name)),
            many => writeln!(out, "{indent}  {}: [{}]", quote(name), many.join(", ")),
        };
    }
}

