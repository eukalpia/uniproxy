//! Проверки здоровья бэкенда: путь, интервал, пороги падения и подъёма.

use super::health_server::is_checked;
use crate::interp::{Check, Ctx, Proxy, Server};
use uniproxy_config::model::{Backend, CheckKind, HealthCheck, ObserveMode};

/// Health checks of a backend: what is the same for all of its servers. What is different is put
/// into `out`, the servers of the route.
pub(super) fn health_of(
    back: &Proxy,
    servers: &[&Server],
    out: &mut [Backend],
    tcp: bool,
    cx: &mut Ctx<'_>,
) -> Option<HealthCheck> {
    super::health_server::warn_unchecked(servers, cx);
    if let Some(s) = servers.iter().find(|s| tcp && s.params.more.observe == Some(ObserveMode::Layer7)) {
        cx.diags.error(s.line, "observe layer7: в mode tcp нет ответов HTTP (HAProxy тоже отказывает), возможен только layer4");
        return None;
    }
    let mut route = base_health(back, servers, tcp);
    if route.enabled {
        super::health_server::share(&mut route, back, servers, out, cx)?;
    }
    super::health_more::apply(route, back, servers, cx)
}

/// Whether anything is checked, and how: the kind of check and what it asks.
fn base_health(back: &Proxy, servers: &[&Server], tcp: bool) -> HealthCheck {
    let defaults = if tcp { HealthCheck::tcp() } else { HealthCheck::default() };
    if !servers.iter().any(|s| is_checked(s)) {
        return HealthCheck { enabled: false, ..defaults };
    }
    let (kind, path, method) = match &back.check {
        // HAProxy asks with OPTIONS unless a method is named.
        Some(Check::Http { method, uri, .. }) => (
            CheckKind::Http,
            Some(uri.clone().unwrap_or_else(|| "/".to_string())),
            method.clone().unwrap_or_else(|| "OPTIONS".to_string()),
        ),
        Some(Check::Wire { kind, .. }) => (kind.clone(), None, defaults.method.clone()),
        // `check` alone, or `option tcp-check`: the connection is the check.
        Some(Check::Tcp { .. }) | None => (CheckKind::Tcp, None, defaults.method.clone()),
    };
    HealthCheck { path, kind, method, ..defaults }
}
