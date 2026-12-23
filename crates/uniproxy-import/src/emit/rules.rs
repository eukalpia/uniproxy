//! Header rules, rule lists and ACL blocks of a site, as written in YAML.

use super::quote;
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
    // The lines of one ACL are next to each other.
    for lines in acls.chunk_by(|a, b| a.name == b.name) {
        let bodies: Vec<String> = lines.iter().map(|a| quote(&a.body.text)).collect();
        let _ = match bodies.as_slice() {
            [one] => writeln!(out, "{indent}  {}: {one}", quote(&lines[0].name)),
            many => writeln!(out, "{indent}  {}: [{}]", quote(&lines[0].name), many.join(", ")),
        };
    }
}

