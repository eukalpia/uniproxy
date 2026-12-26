//! Resolves HAProxy `filter spoe` references, builds top-level `SpoeEngine` configs from
//! SPOE files and `use-backend` servers, and validates event placement and `send-spoe-group`
//! references before emitting YAML.

mod parse;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use uniproxy_config::model::{
    Action, Address, CheckKind, Replicas, RuleText, SpoeEngine, SpoeEvent, SpoeGroup, SpoeHealth,
    SpoeMessage,
};

use crate::env::Env;
use crate::extras::SRC_FILE;
use crate::interp::{Check, Ctx, Mode, Proxy, Server};
use crate::routes::Built;

/// Resolves every `filter spoe` across `proxies`, populates each proxy's `spoe_engines` list,
/// and returns the deduplicated top-level `SpoeEngine` list.
pub(crate) fn resolve(proxies: &mut [Proxy], env: &Env, cx: &mut Ctx<'_>) -> Vec<SpoeEngine> {
    let backend_snap: HashMap<String, Proxy> = proxies
        .iter()
        .filter(|p| p.is_backend())
        .filter_map(|p| p.name.clone().map(|n| (n, p.clone())))
        .collect();

    let mut engines: Vec<SpoeEngine> = Vec::new();
    let mut by_name: HashMap<String, usize> = HashMap::new();

    for proxy in proxies.iter_mut() {
        let filters = proxy.spoe_filters.clone();
        for f in filters {
            let Some(engine) = load_engine(&f.config_file, f.engine.as_deref(), f.line, &backend_snap, env, cx) else {
                continue;
            };
            let name = engine.name.clone();
            if let Some(&idx) = by_name.get(&name) {
                if !same_engine(&engines[idx], &engine) {
                    cx.diags.error(
                        f.line,
                        format!(
                            "filter spoe: движок \"{name}\" уже определён с другими параметрами (файл {})",
                            engines[idx].file
                        ),
                    );
                    continue;
                }
            } else {
                by_name.insert(name.clone(), engines.len());
                engines.push(engine);
            }
            if !proxy.spoe_engines.iter().any(|r| r.text == name) {
                proxy.spoe_engines.push(RuleText {
                    text: name,
                    file: SRC_FILE.to_string(),
                    line: f.line,
                    col: 1,
                });
            }
        }
    }
    engines
}

/// Validates event placement on every built site, route, and TCP listener, plus all
/// `send-spoe-group` engine/group references, so invalid configs report exact `haproxy.cfg`
/// lines rather than failing YAML round-trip validation.
pub(crate) fn check_built(built: &Built, cx: &mut Ctx<'_>) {
    let engines: HashMap<&str, &SpoeEngine> = built.spoe.iter().map(|e| (e.name.as_str(), e)).collect();

    for site in &built.sites {
        let site_has_servers = site.routes.iter().any(|r| match &r.action {
            Action::Proxy(p) => !p.backends.is_empty(),
            _ => false,
        });
        for r in &site.spoe {
            if let Some(eng) = engines.get(r.text.as_str()) {
                for msg in &eng.messages {
                    let Some(ev) = msg.event else { continue };
                    match ev {
                        SpoeEvent::OnClientSession
                        | SpoeEvent::OnSwitchingRules
                        | SpoeEvent::OnFrontendHttpRequest
                        | SpoeEvent::OnBackendHttpRequest
                        | SpoeEvent::OnHttpResponse => {}
                        SpoeEvent::OnServerSession if site_has_servers => {}
                        SpoeEvent::OnServerSession => cx.diags.error(
                            r.line,
                            format!(
                                "filter spoe \"{}\": событие on-server-session (сообщение \"{}\") требует бэкенд-серверов на сайте \"{}\"",
                                eng.name, msg.name, site.host
                            ),
                        ),
                        SpoeEvent::OnFrontendTcpRequest
                        | SpoeEvent::OnBackendTcpRequest
                        | SpoeEvent::OnTcpResponse => cx.diags.error(
                            r.line,
                            format!(
                                "filter spoe \"{}\": TCP-событие {} (сообщение \"{}\") не применимо к HTTP-сайту \"{}\"",
                                eng.name, ev.as_str(), msg.name, site.host
                            ),
                        ),
                    }
                }
            }
        }
        for route in &site.routes {
            let route_has_servers = match &route.action {
                Action::Proxy(p) => !p.backends.is_empty(),
                _ => false,
            };
            for r in &route.spoe {
                if let Some(eng) = engines.get(r.text.as_str()) {
                    for msg in &eng.messages {
                        let Some(ev) = msg.event else { continue };
                        match ev {
                            SpoeEvent::OnBackendHttpRequest | SpoeEvent::OnHttpResponse => {}
                            SpoeEvent::OnServerSession if route_has_servers => {}
                            _ => cx.diags.error(
                                r.line,
                                format!(
                                    "filter spoe \"{}\": событие {} (сообщение \"{}\") не применимо к backend/маршруту сайта \"{}\"",
                                    eng.name, ev.as_str(), msg.name, site.host
                                ),
                            ),
                        }
                    }
                }
            }
        }
    }

    for tcp in &built.tcp {
        for r in &tcp.spoe {
            if let Some(eng) = engines.get(r.text.as_str()) {
                for msg in &eng.messages {
                    let Some(ev) = msg.event else { continue };
                    match ev {
                        SpoeEvent::OnClientSession
                        | SpoeEvent::OnServerSession
                        | SpoeEvent::OnFrontendTcpRequest
                        | SpoeEvent::OnSwitchingRules
                        | SpoeEvent::OnBackendTcpRequest
                        | SpoeEvent::OnTcpResponse => {}
                        SpoeEvent::OnFrontendHttpRequest
                        | SpoeEvent::OnBackendHttpRequest
                        | SpoeEvent::OnHttpResponse => cx.diags.error(
                            r.line,
                            format!(
                                "filter spoe \"{}\": HTTP-событие {} (сообщение \"{}\") не применимо к TCP-слушателю {}",
                                eng.name, ev.as_str(), msg.name, tcp.listen
                            ),
                        ),
                    }
                }
            }
        }
    }

    // Check every `send-spoe-group ENGINE GROUP` across HTTP sites/routes, front rules, and TCP.
    let all_rules = built
        .front
        .rules
        .iter()
        .chain(built.sites.iter().flat_map(|s| {
            s.http_request
                .iter()
                .chain(&s.http_response)
                .chain(s.routes.iter().flat_map(|r| r.http_request.iter().chain(&r.http_response)))
        }))
        .chain(built.tcp.iter().flat_map(|t| t.tcp_request.iter().chain(&t.tcp_response)));

    for rule in all_rules {
        check_send_spoe_group(rule, &engines, cx);
    }
}

fn check_send_spoe_group(rule: &RuleText, engines: &HashMap<&str, &SpoeEngine>, cx: &mut Ctx<'_>) {
    let words: Vec<&str> = rule.text.split_whitespace().collect();
    let rest = match words.as_slice() {
        ["send-spoe-group", rest @ ..] => rest,
        ["session" | "content", "send-spoe-group", rest @ ..] => rest,
        _ => return,
    };
    let (Some(&eng_name), Some(&grp_name)) = (rest.first(), rest.get(1)) else {
        return;
    };
    let Some(eng) = engines.get(eng_name) else {
        cx.diags.error(
            rule.line,
            format!("send-spoe-group: неизвестный SPOE-движок \"{eng_name}\""),
        );
        return;
    };
    if !eng.groups.iter().any(|g| g.name == grp_name) {
        cx.diags.error(
            rule.line,
            format!("send-spoe-group: неизвестная группа \"{grp_name}\" в движке \"{eng_name}\""),
        );
    }
}

fn same_engine(a: &SpoeEngine, b: &SpoeEngine) -> bool {
    a.to == b.to
        && a.timeouts == b.timeouts
        && a.max_frame_size == b.max_frame_size
        && a.max_waiting_frames == b.max_waiting_frames
        && a.pipelining == b.pipelining
        && a.continue_on_error == b.continue_on_error
        && a.force_set_var == b.force_set_var
        && a.set_on_error == b.set_on_error
        && a.set_process_time == b.set_process_time
        && a.set_total_time == b.set_total_time
        && a.register_var_names == b.register_var_names
        && a.var_prefix == b.var_prefix
        && a.health == b.health
        && a.log == b.log
        && a.messages == b.messages
        && a.groups == b.groups
}

fn resolve_file(file: &str, base_dir: Option<&Path>) -> Result<PathBuf, String> {
    let p = Path::new(file);
    if p.is_absolute() {
        return Ok(p.to_path_buf());
    }
    match base_dir {
        Some(dir) => Ok(dir.join(p)),
        None => Err(format!("относительный путь \"{file}\" требует каталога конфига")),
    }
}

fn load_engine(
    config_file: &str,
    scope_wanted: Option<&str>,
    filter_line: usize,
    backends: &HashMap<String, Proxy>,
    env: &Env,
    cx: &mut Ctx<'_>,
) -> Option<SpoeEngine> {
    let path = match resolve_file(config_file, cx.base_dir) {
        Ok(p) => p,
        Err(why) => {
            cx.diags.error(filter_line, format!("filter spoe: {why}"));
            return None;
        }
    };
    let text = match crate::read_file::text(&path) {
        Ok(t) => t,
        Err(e) => {
            cx.diags.error(filter_line, format!("filter spoe: не удалось прочитать \"{config_file}\": {e}"));
            return None;
        }
    };

    let parsed = parse::parse_scope(&text, config_file, scope_wanted, filter_line, env, cx)?;
    let agent = parsed.agent;
    let messages = parsed.messages;
    let groups = parsed.groups;
    let mut ok = parsed.ok;

    // Resolve `use-backend` -> server addresses and optional SPOP health check.
    let Some((be_name, be_line)) = &agent.use_backend else {
        cx.diags.error(filter_line, format!("{config_file}:{}: spoe-agent \"{}\": требуется use-backend", agent.line, agent.name));
        return None;
    };
    let Some(back) = backends.get(be_name) else {
        cx.diags.error(filter_line, format!("{config_file}:{be_line}: use-backend \"{be_name}\": бэкенд не найден"));
        return None;
    };
    if !matches!(back.mode, Mode::Spop | Mode::Tcp) {
        cx.diags.error(
            filter_line,
            format!("{config_file}:{be_line}: use-backend \"{be_name}\": для SPOE нужен режим spop или tcp, не http"),
        );
        return None;
    }
    let mut to: Vec<Address> = Vec::new();
    for srv in &back.servers {
        if !carries_over(srv, be_name, cx) {
            ok = false;
        } else if srv.params.disabled != Some(true)
            && let Some(addr) = &srv.addr
        {
            if to.contains(addr) {
                cx.diags.warn(srv.line, format!("бэкенд SPOE \"{be_name}\": адрес сервера \"{}\" уже есть, агент спрашивается один раз", srv.name));
            } else {
                to.push(addr.clone());
            }
        }
    }
    if to.is_empty() {
        cx.diags.error(back.line, format!("бэкенд SPOE \"{be_name}\": нет ни одного сервера"));
        return None;
    }
    let health = spoe_health_of(back, cx);

    // Filter messages/groups declared by this `spoe-agent` (matching HAProxy: an agent only
    // activates messages listed in its `messages` and `groups` directives).
    let msg_map: HashMap<&str, usize> = messages.iter().enumerate().map(|(i, m)| (m.name.as_str(), i)).collect();
    let grp_map: HashMap<&str, usize> = groups.iter().enumerate().map(|(i, g)| (g.name.as_str(), i)).collect();

    let mut active_msg_indices: Vec<usize> = Vec::new();
    let mut active_msg_set: HashSet<usize> = HashSet::new();
    for (mname, mline) in &agent.messages {
        let Some(&idx) = msg_map.get(mname.as_str()) else {
            cx.diags.error(filter_line, format!("{config_file}:{mline}: spoe-agent \"{}\": неизвестное сообщение \"{mname}\"", agent.name));
            ok = false;
            continue;
        };
        if active_msg_set.insert(idx) {
            active_msg_indices.push(idx);
        }
    }

    let mut active_groups: Vec<SpoeGroup> = Vec::new();
    let mut seen_groups: HashSet<String> = HashSet::new();
    for (gname, gline) in &agent.groups {
        let Some(&gidx) = grp_map.get(gname.as_str()) else {
            cx.diags.error(filter_line, format!("{config_file}:{gline}: spoe-agent \"{}\": неизвестная группа \"{gname}\"", agent.name));
            ok = false;
            continue;
        };
        if !seen_groups.insert(gname.clone()) {
            continue;
        }
        let raw_g = &groups[gidx];
        if raw_g.messages.is_empty() {
            cx.diags.error(filter_line, format!("{config_file}:{}: spoe-group \"{gname}\": пустой список сообщений", raw_g.line));
            ok = false;
            continue;
        }
        let mut gmsgs = Vec::new();
        for (mname, mline) in &raw_g.messages {
            let Some(&midx) = msg_map.get(mname.as_str()) else {
                cx.diags.error(filter_line, format!("{config_file}:{mline}: spoe-group \"{gname}\": неизвестное сообщение \"{mname}\""));
                ok = false;
                continue;
            };
            if active_msg_set.insert(midx) {
                active_msg_indices.push(midx);
            }
            gmsgs.push(mname.clone());
        }
        active_groups.push(SpoeGroup {
            name: gname.clone(),
            messages: gmsgs,
            line: raw_g.line,
            col: 1,
        });
    }

    if active_msg_indices.is_empty() {
        cx.diags.error(filter_line, format!("{config_file}:{}: spoe-agent \"{}\": не заданы messages или groups", agent.line, agent.name));
        return None;
    }

    // Validate message ACLs, conditions, and argument expressions early.
    let mut out_messages = Vec::with_capacity(active_msg_indices.len());
    for idx in active_msg_indices {
        let m = &messages[idx];
        let mut msg_acls = cx.acls.clone();
        for acl in &m.acls {
            if let Err(e) = msg_acls.add_line(&format!("acl {} {}", acl.name, acl.body.text)) {
                cx.diags.error(
                    filter_line,
                    format!("{config_file}:{}: spoe-message \"{}\": acl {}: {}", acl.body.line, m.name, acl.name, e.message),
                );
                ok = false;
            }
        }
        if let Some(cond) = &m.cond
            && let Err(e) = msg_acls.condition(&cond.text)
        {
            cx.diags.error(
                filter_line,
                format!("{config_file}:{}: spoe-message \"{}\": условие \"{}\": {}", cond.line, m.name, cond.text, e.message),
            );
            ok = false;
        }
        for arg in &m.args {
            if let Err(e) = msg_acls.expr(&arg.expr.text) {
                cx.diags.error(
                    filter_line,
                    format!("{config_file}:{}: spoe-message \"{}\": аргумент \"{}\": {}", arg.expr.line, m.name, arg.expr.text, e.message),
                );
                ok = false;
            }
        }
        out_messages.push(SpoeMessage {
            name: m.name.clone(),
            event: m.event,
            cond: m.cond.clone(),
            acls: m.acls.clone(),
            args: m.args.clone(),
            line: m.line,
            col: 1,
        });
    }

    if !ok {
        return None;
    }

    // HAProxy `flt_spoe.c`: engine id is `engine` from `filter spoe engine NAME`, else `spoe-agent NAME`.
    // HAProxy `var-prefix` defaults to `spoe-agent NAME`, which must only contain `[A-Za-z0-9_.]`.
    let engine_name = scope_wanted.unwrap_or(&agent.name).to_string();
    let var_prefix = match agent.var_prefix {
        Some(pfx) => pfx,
        None => {
            if !agent.name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.') {
                cx.diags.error(
                    filter_line,
                    format!(
                        "{config_file}:{}: spoe-agent \"{}\": имя содержит символы вне [A-Za-z0-9_.]; задайте option var-prefix",
                        agent.line, agent.name
                    ),
                );
                return None;
            }
            agent.name.clone()
        }
    };

    Some(SpoeEngine {
        name: engine_name,
        to,
        timeouts: agent.timeouts,
        max_frame_size: agent.max_frame_size,
        max_waiting_frames: agent.max_waiting_frames,
        pipelining: agent.pipelining,
        continue_on_error: agent.continue_on_error,
        force_set_var: agent.force_set_var,
        set_on_error: agent.set_on_error,
        set_process_time: agent.set_process_time,
        set_total_time: agent.set_total_time,
        register_var_names: agent.register_var_names,
        var_prefix,
        messages: out_messages,
        groups: active_groups,
        health,
        log: agent.log,
        file: config_file.to_string(),
        line: agent.line,
    })
}

/// Says what of a server of agents does not come over. `false`: without that it would be another connection
/// than the one that was asked for, so there is no engine.
fn carries_over(srv: &Server, backend: &str, cx: &mut Ctx<'_>) -> bool {
    let p = &srv.params;
    let mut whole = true;
    let needed = [
        (p.ssl == Some(true), "ssl"),
        (p.introduction.is_wanted(), "send-proxy"),
        (!matches!(srv.replicas, Replicas::One), "server-template"),
    ];
    for (_, what) in needed.into_iter().filter(|n| n.0) {
        cx.diags.error(srv.line, format!("бэкенд SPOE \"{backend}\", сервер \"{}\": {what} для агентов не поддерживается", srv.name));
        whole = false;
    }
    if p.disabled == Some(true) {
        cx.diags.warn(srv.line, format!("бэкенд SPOE \"{backend}\": сервер \"{}\" выключен (disabled) и не переносится", srv.name));
    }
    let lost = [(p.backup == Some(true), "backup"), (p.weight.is_some(), "weight"), (p.maxconn.is_some(), "maxconn")];
    for (_, what) in lost.into_iter().filter(|n| n.0) {
        cx.diags.warn(srv.line, format!("бэкенд SPOE \"{backend}\", сервер \"{}\": {what} не переносится, агенты спрашиваются по очереди", srv.name));
    }
    whole
}

fn spoe_health_of(back: &Proxy, cx: &mut Ctx<'_>) -> Option<SpoeHealth> {
    let any_checked = back.servers.iter().any(|s| s.params.check == Some(true));
    let is_spop_check = matches!(&back.check, Some(Check::Wire { kind: CheckKind::Spop, .. }));
    if !is_spop_check && !any_checked {
        return None;
    }
    if let Some(other) = &back.check
        && !is_spop_check
    {
        let line = match other {
            Check::Http { line, .. } | Check::Tcp { line } | Check::Wire { line, .. } => *line,
        };
        cx.diags.warn(
            line,
            "для SPOE-агентов UniProxy выполняет SPOP-проверку здоровья (HELLO с healthcheck)",
        );
    }
    let mut h = SpoeHealth::default();
    if let Some(s) = back.servers.iter().find(|s| s.params.check == Some(true)) {
        if let Some(ms) = s.params.inter {
            h.every = Duration::from_millis(ms.max(10));
        }
        if let Some(r) = s.params.rise {
            h.rise = r.max(1);
        }
        if let Some(f) = s.params.fall {
            h.fall = f.max(1);
        }
    }
    if let Some(&(ms, _)) = back.timeouts.get("check") {
        h.timeout = Duration::from_millis(ms.max(10));
    }
    Some(h)
}
