//! Хост и путь маршрута: из условия выбираются имя хоста и матчер запроса.

use crate::cond::Prim;
use uniproxy_config::model::{Matcher, PathMatch};

pub(super) fn host_of(set: &[Prim]) -> Option<&str> {
    set.iter().find_map(|p| match p {
        Prim::Host(h) => Some(h.as_str()),
        _ => None,
    })
}

pub(super) fn matcher_of(set: &[Prim]) -> Matcher {
    let mut path = PathMatch::Prefix(String::new());
    let mut methods = Vec::new();
    let mut headers = Vec::new();
    for p in set {
        match p {
            Prim::Host(_) => {}
            Prim::Path(pm) => path = pm.clone(),
            Prim::Method(ms) => methods = ms.clone(),
            Prim::Header(n, vm) => headers.push((n.clone(), vm.clone())),
        }
    }
    Matcher {
        path,
        methods,
        headers,
        query: Vec::new(),
    }
}
