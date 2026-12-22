//! Заголовки: свёртка `set-header` / `del-header` фронтенда и бэкенда.

use crate::interp::{HttpAction, HttpRule, Proxy};
use uniproxy_config::model::HeaderRules;

/// Заголовки фронтенда (`set-header`, `del-header`), свёрнутые в итоговое состояние по имени.
pub(super) fn frontend_header_rules(p: &Proxy) -> Vec<(String, Option<String>)> {
    collapse(p.http_rules.iter().filter(|r| r.frontend))
}

pub(super) fn backend_header_rules(p: &Proxy) -> Vec<(String, Option<String>)> {
    collapse(p.http_rules.iter().filter(|r| !r.frontend))
}

/// `None` — удалить заголовок, `Some(v)` — задать. Порядок правил важен: последнее побеждает.
fn collapse<'a>(rules: impl Iterator<Item = &'a HttpRule>) -> Vec<(String, Option<String>)> {
    let mut state: Vec<(String, Option<String>)> = Vec::new();
    for r in rules {
        let (name, value) = match &r.action {
            HttpAction::SetHeader { name, value } => (name, Some(value.clone())),
            HttpAction::DelHeader { name } => (name, None),
            _ => continue,
        };
        match state.iter_mut().find(|(n, _)| n == name) {
            Some(slot) => slot.1 = value,
            None => state.push((name.clone(), value)),
        }
    }
    state
}

pub(super) fn headers_from(
    front: &[(String, Option<String>)],
    back: &[(String, Option<String>)],
) -> HeaderRules {
    let mut state: Vec<(String, Option<String>)> = front.to_vec();
    for (name, value) in back {
        match state.iter_mut().find(|(n, _)| n == name) {
            Some(slot) => slot.1 = value.clone(),
            None => state.push((name.clone(), value.clone())),
        }
    }
    let mut rules = HeaderRules::default();
    for (name, value) in state {
        match value {
            Some(v) => rules.set.push((name, v)),
            None => rules.remove.push(name),
        }
    }
    rules
}
