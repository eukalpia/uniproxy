//! The values of a check that a server may have of its own: `observe`, `error-limit`, `on-error`,
//! `init-state` and the agent. The route takes the value most of its checked servers have; a
//! server with another value keeps it, and so does every server with a named check.

use std::time::Duration;

use crate::interp::{Ctx, Server};
use uniproxy_config::model::{AgentCheck, CheckKind, HealthCheck, InitState, ObserveMode, OnError, ServerCheck};

/// What one checked server has.
struct Own {
    observe: Option<ObserveMode>,
    error_limit: u32,
    on_error: OnError,
    init_state: InitState,
    agent: Option<AgentCheck>,
    h2: bool,
    reuse: bool,
}

/// Sets the values of `route` and the overrides of each server in `each` (one per server, as
/// `servers`). `None`: a server's values are wrong, and the error is said.
pub(super) fn share(route: &mut HealthCheck, servers: &[&Server], each: &mut [ServerCheck], cx: &mut Ctx<'_>) -> Option<()> {
    let mut owns: Vec<(usize, Own)> = Vec::new();
    for (i, (s, c)) in servers.iter().zip(each.iter()).enumerate() {
        if !c.off {
            owns.push((i, own_of(s, cx)?));
        }
    }
    let plain: Vec<&Own> = owns.iter().filter(|(i, _)| each[*i].base.is_none()).map(|(_, o)| o).collect();
    // HTTP/2 is a choice of an HTTP check; the other kinds have no such request.
    let http = route.kind == CheckKind::Http;
    if !plain.is_empty() {
        route.h2 = most_common(plain.iter().map(|o| o.h2).collect()).unwrap_or(false) && http;
        // As in HAProxy it is for HTTP checks of one connection, and the others take no notice of it.
        route.reuse = most_common(plain.iter().map(|o| o.reuse).collect()).unwrap_or(false) && http;
        route.observe = most_common(plain.iter().map(|o| o.observe).collect()).flatten();
        route.error_limit = most_common(plain.iter().map(|o| o.error_limit).collect()).unwrap_or(10);
        route.on_error = most_common(plain.iter().map(|o| o.on_error).collect()).unwrap_or(OnError::FailCheck);
        route.init_state = most_common(plain.iter().map(|o| o.init_state).collect()).unwrap_or_default();
        route.agent = most_common(plain.iter().map(|o| o.agent.clone()).collect()).flatten();
    }
    for (i, o) in owns {
        let named = each[i].base.is_some();
        let c = &mut each[i];
        c.observe = pick(named, o.observe, route.observe);
        c.error_limit = pick(named, o.error_limit, route.error_limit);
        c.on_error = pick(named, o.on_error, route.on_error);
        c.init_state = pick(named, o.init_state, route.init_state);
        c.agent = pick(named, o.agent, route.agent.clone());
        c.h2 = if http { pick(named, o.h2, route.h2) } else { None };
        c.reuse = if http { pick(false, o.reuse, route.reuse) } else { None };
        if !http && o.h2 {
            cx.diags.warn(servers[i].line, "check-proto h2 действует только для HTTP-проверки: здесь не переносится");
        }
    }
    Some(())
}

/// The override of a server: its own value when it is not the route's, or always for a server
/// with a named check, whose check does not come from the route.
fn pick<T: PartialEq>(named: bool, own: T, route: T) -> Option<T> {
    (named || own != route).then_some(own)
}

fn own_of(s: &Server, cx: &mut Ctx<'_>) -> Option<Own> {
    let m = &s.params.more;
    let agent = if m.agent_check {
        let Some(port) = m.agent_port else {
            cx.diags.error(s.line, "agent-check без agent-port: нужен порт агента");
            return None;
        };
        Some(AgentCheck {
            addr: m.agent_addr,
            port,
            inter: Duration::from_millis(m.agent_inter.unwrap_or(2_000)),
            send: m.agent_send.clone().map(String::into_bytes),
        })
    } else {
        None
    };
    Some(Own {
        observe: m.observe,
        error_limit: m.error_limit.unwrap_or(10),
        on_error: m.on_error.unwrap_or(OnError::FailCheck),
        init_state: m.init_state.unwrap_or_default(),
        agent,
        h2: m.check_h2.unwrap_or(false),
        reuse: m.check_reuse,
    })
}

/// The value that most of `values` have; on a tie, the one that comes first.
fn most_common<T: PartialEq + Clone>(values: Vec<T>) -> Option<T> {
    let mut best: Option<(usize, usize)> = None;
    for (i, v) in values.iter().enumerate() {
        let n = values.iter().filter(|w| *w == v).count();
        if best.is_none_or(|(_, m)| n > m) {
            best = Some((i, n));
        }
    }
    best.map(|(i, _)| values[i].clone())
}
