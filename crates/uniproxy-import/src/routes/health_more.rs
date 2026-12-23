//! Health checks beyond the base check: the rules of http-check and tcp-check. The values that
//! servers may have of their own are in `health_values`.
use crate::interp::{Check, Ctx, Proxy, Server};
use uniproxy_config::model::{CheckKind, HealthCheck};

pub(super) fn apply(mut base: HealthCheck, back: &Proxy, servers: &[&Server], cx: &mut Ctx<'_>) -> Option<HealthCheck> {
    if !base.enabled {
        return off_or_error(base, servers, cx);
    }
    rules(&mut base, back, cx);
    Some(base)
}

/// The rules of the check of a proxy (its `http-check` and `tcp-check` lines), for the kind of
/// check that it has. Shared by a backend and a `healthcheck` section.
pub(super) fn rules(base: &mut HealthCheck, back: &Proxy, cx: &mut Ctx<'_>) {
    let checks = &back.checks;
    base.log_checks = checks.log_checks.is_some();
    if base.kind == CheckKind::Http {
        base.path_fmt = checks.uri_fmt.as_ref().map(|(f, _)| f.clone());
        base.body = checks.body.as_ref().map(|(b, _)| b.clone());
        base.send_state = checks.send_state.is_some();
        base.vars = checks.vars.iter().map(|(a, _)| a.clone()).collect();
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
    lines
        .chain(c.host.as_ref().map(|(_, l)| *l))
        .chain(c.vars.iter().map(|(_, l)| *l))
        .chain(c.uri_fmt.as_ref().map(|(_, l)| *l))
        .chain(c.body.as_ref().map(|(_, l)| *l))
        .chain(c.send_state)
        .chain(c.disable_on_404)
        .min()
}
