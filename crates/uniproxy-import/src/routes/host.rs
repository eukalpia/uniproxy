//! Хост и путь маршрута: из условия выбираются имя хоста и матчер запроса.

use super::rules::rule_text;
use crate::cond::Prim;
use uniproxy_config::model::{Matcher, PathMatch};

pub(super) fn host_of(set: &[Prim]) -> Option<&str> {
    set.iter().find_map(|p| match p {
        Prim::Host(h) => Some(h.as_str()),
        _ => None,
    })
}

/// `line` is that of the rule.
pub(super) fn matcher_of(set: &[Prim], line: usize) -> Matcher {
    let mut path = PathMatch::Prefix(String::new());
    let mut methods = Vec::new();
    let mut headers = Vec::new();
    let mut acls: Vec<&str> = Vec::new();
    let mut unless = None;
    for p in set {
        match p {
            Prim::Host(_) => {}
            Prim::Path(pm) => path = pm.clone(),
            Prim::Method(ms) => methods = ms.clone(),
            Prim::Header(n, vm) => headers.push((n.clone(), vm.clone())),
            Prim::Acl(text) => acls.push(text),
            Prim::Unless(text) => unless = Some(format!("unless {text}")),
        }
    }
    Matcher {
        path,
        methods,
        headers,
        query: Vec::new(),
        cond: unless.or_else(|| (!acls.is_empty()).then(|| format!("if {}", acls.join(" ")))).map(|text| rule_text(&text, line)),
    }
}
