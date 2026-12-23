//! Health checks beyond the base check: intervals, init-state, agent, observe, http-check and
//! tcp-check steps. Values shared by a backend must be the same for every server.
use super::persist::uniform;
use crate::interp::{Check, Ctx, Proxy, Server};
use std::time::Duration;
use uniproxy_config::model::{AgentCheck, HealthCheck, OnError};

pub(super) fn apply(mut base: HealthCheck, back: &Proxy, servers: &[&Server], tcp: bool, cx: &mut Ctx<'_>) -> Option<HealthCheck> {
    let checks = &back.checks;
    checks_only(back, tcp, cx)?;
    // check-ssl and check-send-proxy: the route's `tls` and `send_proxy` (HAProxy's per-server flags).
    let tls = uniform(servers, |s| s.params.more.check_ssl, "check-ssl", cx)?;
    let send_proxy = uniform(servers, |s| s.params.more.check_send_proxy, "check-send-proxy", cx)?;
    if !base.enabled {
        if let (Some(s), true) = (servers.first(), tls.is_some() || send_proxy.is_some()) {
            cx.diags.error(s.line, "check-ssl и check-send-proxy без проверки: проверок нет, настройка не действует");
        }
        return off_or_error(base, servers, cx);
    }
    base.tls = tls;
    base.send_proxy = send_proxy;
    base.fastinter = uniform(servers, |s| s.params.more.fastinter, "fastinter", cx)?.map(Duration::from_millis);
    base.downinter = uniform(servers, |s| s.params.more.downinter, "downinter", cx)?.map(Duration::from_millis);
    base.init_state = uniform(servers, |s| s.params.more.init_state.unwrap_or_default(), "init-state", cx)?;
    base.sni = uniform(servers, |s| s.params.more.check_sni.clone(), "check-sni", cx)?;
    base.observe = uniform(servers, |s| s.params.more.observe, "observe", cx)?;
    base.error_limit = uniform(servers, |s| s.params.more.error_limit.unwrap_or(10), "error-limit", cx)?;
    base.on_error = uniform(servers, |s| s.params.more.on_error.unwrap_or(OnError::FailCheck), "on-error", cx)?;
    base.agent = agent(servers, cx)?;
    base.log_checks = checks.log_checks.is_some();
    base.disable_on_404 = checks.disable_on_404.is_some();
    base.expect = checks.expect.iter().map(|(r, _)| r.clone()).collect();
    base.headers = checks.headers.iter().map(|(n, v, _)| (n.clone(), v.clone())).collect();
    base.host = checks.host.as_ref().map(|(h, _)| h.clone());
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
        if m.fastinter.is_some() || m.downinter.is_some() || m.init_state.is_some() || m.check_sni.is_some() {
            cx.diags.warn(s.line, format!("сервер \"{}\": fastinter, downinter, init-state и check-sni не действуют без check", s.name));
        }
    }
    Some(base)
}

fn checks_only(back: &Proxy, tcp: bool, cx: &mut Ctx<'_>) -> Option<()> {
    if !tcp {
        return Some(());
    }
    let c = &back.checks;
    let refuse = c.expect.first().map(|(_, l)| *l).or(c.headers.first().map(|(_, _, l)| *l)).or(c.host.as_ref().map(|(_, l)| *l)).or(c.disable_on_404);
    if let Some(line) = refuse {
        cx.diags.error(line, "http-check в TCP-бэкенде не переносится: в TCP нет HTTP-проверки");
        return None;
    }
    Some(())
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
