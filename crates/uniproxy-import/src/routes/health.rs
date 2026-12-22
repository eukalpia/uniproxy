//! Проверки здоровья бэкенда: путь, интервал, пороги падения и подъёма.

use crate::interp::{Check, Ctx, Proxy, Server};
use std::time::Duration;
use uniproxy_config::model::{CheckKind, HealthCheck};

/// Health check of a backend: kind and intervals, then the extras from health_more.
pub(super) fn health_of(
    back: &Proxy,
    servers: &[&Server],
    tcp: bool,
    cx: &mut Ctx<'_>,
) -> Option<HealthCheck> {
    let base = base_health(back, servers, tcp, cx)?;
    super::health_more::apply(base, back, servers, tcp, cx)
}

/// Base check: the check flag of the servers, the kind, inter, fall and rise.
fn base_health(
    back: &Proxy,
    servers: &[&Server],
    tcp: bool,
    cx: &mut Ctx<'_>,
) -> Option<HealthCheck> {
    if let (true, Some(Check::Http { line, .. })) = (tcp, &back.check) {
        cx.diags.error(
            *line,
            "option httpchk в TCP-бэкенде не переносится: в TCP нет HTTP-проверки",
        );
        return None;
    }
    let checked: Vec<bool> = servers
        .iter()
        .map(|s| s.params.check.unwrap_or(false))
        .collect();
    let defaults = if tcp { HealthCheck::tcp() } else { HealthCheck::default() };
    if checked.iter().all(|c| !c) {
        return Some(HealthCheck { enabled: false, ..defaults });
    }
    if let Some(i) = checked.iter().position(|c| !c) {
        cx.diags.error(
            servers[i].line,
            format!("check включён не у всех серверов бэкенда: проверки UniProxy общие для бэкенда (сервер \"{}\")", servers[i].name),
        );
        return None;
    }
    let inter = uniform(servers, |s| s.params.inter.unwrap_or(2_000), "inter", cx)?;
    let fall = uniform(servers, |s| s.params.fall.unwrap_or(3), "fall", cx)?;
    let rise = uniform(servers, |s| s.params.rise.unwrap_or(2), "rise", cx)?;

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
    let timeout = back
        .timeouts
        .get("check")
        .map(|(ms, _)| *ms)
        .unwrap_or(inter);
    Some(HealthCheck {
        enabled: true,
        path,
        every: Duration::from_millis(inter),
        timeout: Duration::from_millis(timeout),
        rise,
        fall,
        kind,
        method,
        ..defaults
    })
}

fn uniform<T: PartialEq + Copy + std::fmt::Display>(
    servers: &[&Server],
    get: impl Fn(&Server) -> T,
    what: &str,
    cx: &mut Ctx<'_>,
) -> Option<T> {
    let first = get(servers[0]);
    for s in &servers[1..] {
        if get(s) != first {
            cx.diags.error(
                s.line,
                format!("{what} у серверов бэкенда разный: UniProxy берёт одно значение на бэкенд"),
            );
            return None;
        }
    }
    Some(first)
}
