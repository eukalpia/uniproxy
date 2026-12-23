//! Health checks beyond the base check: init-state, agent, observe, http-check and
//! tcp-check steps. Values shared by a backend must be the same for every server.
use super::health_server::is_checked;
use super::persist::uniform;
use crate::interp::{Check, Ctx, Proxy, Server};
use std::time::Duration;
use uniproxy_config::model::{AgentCheck, CheckKind, HealthCheck, OnError};

pub(super) fn apply(mut base: HealthCheck, back: &Proxy, servers: &[&Server], cx: &mut Ctx<'_>) -> Option<HealthCheck> {
    let checks = &back.checks;
    if !base.enabled {
        return off_or_error(base, servers, cx);
    }
    let checked: Vec<&Server> = servers.iter().copied().filter(|s| is_checked(s)).collect();
    let servers = &checked[..];
    base.init_state = uniform(servers, |s| s.params.more.init_state.unwrap_or_default(), "init-state", cx)?;
    base.observe = uniform(servers, |s| s.params.more.observe, "observe", cx)?;
    base.error_limit = uniform(servers, |s| s.params.more.error_limit.unwrap_or(10), "error-limit", cx)?;
    base.on_error = uniform(servers, |s| s.params.more.on_error.unwrap_or(OnError::FailCheck), "on-error", cx)?;
    base.agent = agent(servers, cx)?;
    base.log_checks = checks.log_checks.is_some();
    if base.kind == CheckKind::Http {
        base.disable_on_404 = checks.disable_on_404.is_some();
        base.expect = checks.expect.iter().map(|(r, _)| r.clone()).collect();
        base.headers = checks.headers.iter().map(|(n, v, _)| (n.clone(), v.clone())).collect();
        base.host = checks.host.as_ref().map(|(h, _)| h.clone());
    } else if let Some(line) = first_http_check(checks) {
        cx.diags.warn(line, "http-check без option httpchk не действует, как и в HAProxy");
    }
    base.tcp_steps = checks.tcp_steps.iter().map(|(s, _)| s.clone()).collect();
    if !base.tcp_steps.is_empty() && !matches!(back.check, Some(Check::Tcp { .. })) {
        let line = checks.tcp_steps[0].1;
        cx.diags.warn(line, "правила tcp-check без option tcp-check не переносятся: проверка только соединением");
        base.tcp_steps.clear();
    }
    Some(base)
}

fn off_or_error(base: HealthCheck, servers: &[&Server], cx: &mut Ctx<'_>) -> Option<HealthCheck> {
    for s in servers {
        let m = &s.params.more;
        if m.observe.is_some() || m.agent_check || m.error_limit.is_some() || m.on_error.is_some() {
            cx.diags.error(s.line, format!("сервер \"{}\": observe, agent-check, error-limit и on-error переносятся только вместе с check", s.name));
            return None;
        }
    }
    Some(base)
}

fn first_http_check(c: &crate::interp::CheckExtra) -> Option<usize> {
    let lines = c.expect.iter().map(|(_, l)| *l).chain(c.headers.iter().map(|(_, _, l)| *l));
    lines.chain(c.host.as_ref().map(|(_, l)| *l)).chain(c.disable_on_404).min()
}

fn agent(servers: &[&Server], cx: &mut Ctx<'_>) -> Option<Option<AgentCheck>> {
    let on = uniform(servers, |s| s.params.more.agent_check, "agent-check", cx)?;
    if !on {
        return Some(None);
    }
    let port = uniform(servers, |s| s.params.more.agent_port, "agent-port", cx)?;
    let Some(port) = port else {
        cx.diags.error(servers.first().map_or(0, |s| s.line), "agent-check без agent-port: нужен порт агента");
        return None;
    };
    let inter = uniform(servers, |s| s.params.more.agent_inter.unwrap_or(2_000), "agent-inter", cx)?;
    let send = uniform(servers, |s| s.params.more.agent_send.clone(), "agent-send", cx)?;
    Some(Some(AgentCheck { port, inter: Duration::from_millis(inter), send: send.map(String::into_bytes) }))
}
