//! Директивы `option` и `no option`: проверки и поведение, которое не переносится.

use super::check_list::Request;
use super::checks::{httpchk_args, Check, Httpchk};
use super::{Ctx, Proxy};
use crate::lexer::Word;
use crate::sections::Kind;
use uniproxy_config::model::{user_problem, CheckKind, MysqlMode};

pub(super) fn option(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>, inherited: bool) {
    let Some(name) = args.first() else {
        cx.diags.error(line, "option: нужно имя опции");
        return;
    };
    let rest = &args[1..];
    if handled(p, &name.text, rest, line, cx, inherited) {
        return;
    }
    match name.text.as_str() {
        "httpchk" => {
            if !takes_checks(p, "httpchk", line, cx, inherited) {
                return;
            }
            match httpchk_args(rest) {
                Ok(Httpchk { method, uri, version, host }) => {
                    let version = match version {
                        Some(v) => match super::check_more::http_version(&v) {
                            Some(v) => Some(v),
                            None => {
                                cx.diags.error(line, format!("option httpchk: версия {v} не переносится, UniProxy шлёт HTTP/1.0 или HTTP/1.1"));
                                return;
                            }
                        },
                        None => None,
                    };
                    let req = Request { method: method.clone(), uri: uri.clone(), host, version, ..Request::default() };
                    p.checks.add_implicit(req, line);
                    p.check = Some(Check::Http { method, uri, line });
                }
                Err(msg) => cx.diags.error(line, msg),
            }
        }
        "tcp-check" => p.check = Some(Check::Tcp { line }),
        "forwardfor" => super::forwardfor::option(p, rest, line, cx, inherited),
        "mysql-check" | "pgsql-check" | "ldap-check" | "ssl-hello-chk" | "spop-check" => {
            wire_check(p, &name.text, rest, line, cx, inherited)
        }
        "ssl-hello" => {
            cx.diags.error(line, "option ssl-hello: тип проверки не переносится, используйте ssl-hello-chk");
        }
        "accept-invalid-http-request" | "accept-invalid-http-response" => cx.diags.error(
            line,
            format!(
                "option {}: ослабляет проверку HTTP, UniProxy такого не делает",
                name.text
            ),
        ),
        "disable-h2-upgrade" => cx.diags.warn(
            line,
            "option disable-h2-upgrade: UniProxy не переходит на HTTP/2 по Upgrade: h2c ни при какой настройке, опция ничего не меняет",
        ),
        "forceclose"
        | "logasap"
        | "http-use-htx"
        | "tcp-smart-accept"
        | "tcp-smart-connect"
        | "splice-auto"
        | "splice-request"
        | "splice-response"
        | "contstats"
        | "socket-stats"
        | "independent-streams"
        | "http-no-delay"
        | "http-pretend-keepalive"
        | "http-ignore-probes" => cx.diags.warn(
            line,
            format!(
                "option {} не переносится: на поведение маршрутов не влияет",
                name.text
            ),
        ),
        other => cx
            .diags
            .error(line, format!("option {other}: не поддерживается")),
    }
}

/// Whether the section has servers to check, or hands the option on to those that have.
pub(super) fn takes_checks(p: &Proxy, name: &str, line: usize, cx: &mut Ctx<'_>, inherited: bool) -> bool {
    let takes = p.is_backend() || p.kind == Kind::Defaults;
    if !takes && !inherited {
        cx.diags.error(line, format!("option {name} не допускается в секции frontend: проверки задаются в backend"));
    }
    takes
}

/// `option mysql-check`, `pgsql-check`, `ldap-check`, `ssl-hello-chk`: the backend's check kind.
fn wire_check(p: &mut Proxy, name: &str, rest: &[Word], line: usize, cx: &mut Ctx<'_>, inherited: bool) {
    if !takes_checks(p, name, line, cx, inherited) {
        return;
    }
    match wire_kind(name, rest) {
        Ok(kind) => p.check = Some(Check::Wire { kind, line }),
        Err(msg) => cx.diags.error(line, msg),
    }
}

/// The arguments of a wire check, as tcpcheck.c reads them. `user` is the only option, and it
/// must fit the packet (see `user_problem`).
fn wire_kind(name: &str, rest: &[Word]) -> Result<CheckKind, String> {
    let words: Vec<&str> = rest.iter().map(|w| w.text.as_str()).collect();
    let kind = match (name, words.as_slice()) {
        ("ldap-check", []) => CheckKind::Ldap,
        ("ssl-hello-chk", []) => CheckKind::SslHello,
        ("spop-check", []) => CheckKind::Spop,
        ("ldap-check" | "ssl-hello-chk" | "spop-check", _) => return Err(format!("option {name}: лишние аргументы не переносятся")),
        ("pgsql-check", ["user", user]) => CheckKind::Pgsql { user: (*user).to_string() },
        ("pgsql-check", _) => return Err("option pgsql-check: ожидалось user <имя>".into()),
        ("mysql-check", []) => CheckKind::Mysql { user: None, mode: MysqlMode::Post41 },
        ("mysql-check", ["user", user, mode @ ..]) => {
            let mode = match mode {
                [] | ["post-41"] => MysqlMode::Post41,
                ["pre-41"] => MysqlMode::Pre41,
                [m] if m.starts_with("post-80") => {
                    return Err(format!("option mysql-check: {m} не переносится: UniProxy входит по протоколу 4.1 или 4.0"));
                }
                _ => return Err("option mysql-check: ожидалось user <имя> [post-41|pre-41]".into()),
            };
            CheckKind::Mysql { user: Some((*user).to_string()), mode }
        }
        ("mysql-check", _) => return Err("option mysql-check: ожидалось user <имя> [post-41|pre-41]".into()),
        _ => return Err(format!("option {name}: неизвестные аргументы")),
    };
    let problem = match &kind {
        CheckKind::Mysql { user: Some(u), .. } | CheckKind::Pgsql { user: u } => user_problem(&kind, u),
        _ => None,
    };
    match problem {
        Some(problem) => Err(format!("option {name}: {problem}")),
        None => Ok(kind),
    }
}

/// Options handled by the persist, site and logging modules: option and no option.
fn handled(p: &mut Proxy, name: &str, rest: &[Word], line: usize, cx: &mut Ctx<'_>, inherited: bool) -> bool {
    if super::persist::option(p, name, rest, line, cx, false)
        || super::site_opts::option(p, name, rest, line, cx, false)
        || super::logging::option(p, name, rest, line, cx, false)
        || super::server_socket::option(p, name, line, cx, inherited, false)
    {
        return true;
    }
    // Backend checks. An inherited option is ignored in a frontend, as in HAProxy.
    if inherited && !p.is_backend() {
        return matches!(name, "redis-check" | "smtpchk" | "external-check" | "log-health-checks");
    }
    super::check_more::option(p, name, rest, line, cx)
}

pub(super) fn no_option(p: &mut Proxy, rest: &[Word], line: usize, cx: &mut Ctx<'_>) {
    if rest.first().is_some_and(|w| w.is("forwardfor")) {
        p.xff = None;
        cx.diags.warn(
            line,
            "no option forwardfor не отключает X-Forwarded-For в UniProxy: UniProxy всегда пишет X-Forwarded-For сам и отбрасывает чужое значение вне trusted_proxies",
        );
        return;
    }
    if let Some((name, args)) = rest.split_first() {
        let negated = true;
        if super::persist::option(p, &name.text, args, line, cx, negated)
            || super::site_opts::option(p, &name.text, args, line, cx, negated)
            || super::logging::option(p, &name.text, args, line, cx, negated)
            || super::server_socket::option(p, &name.text, line, cx, false, negated)
        {
            return;
        }
        if name.text == "log-health-checks" {
            p.checks.log_checks = None;
            return;
        }
    }
    match rest.first().map(|w| w.text.as_str()) {
        // (HAProxy refuses these lines. What they ask for is clear.)
        Some("httpchk" | "tcp-check" | "spop-check" | "mysql-check" | "pgsql-check" | "ldap-check" | "ssl-hello-chk" | "redis-check" | "smtpchk" | "external-check") => {
            p.check = None;
            p.checks.drop_implicit();
        }
        Some(other) => cx.diags.warn(
            line,
            format!("no option {other} не переносится: на поведение маршрутов не влияет"),
        ),
        None => cx.diags.error(line, "no option: нужно имя опции"),
    }
}
