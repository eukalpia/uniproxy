//! Директивы `option` и `no option`: проверки и поведение, которое не переносится.

use super::checks::{httpchk_args, Check};
use super::{Ctx, Proxy};
use crate::lexer::Word;
use uniproxy_config::model::{user_problem, CheckKind, MysqlMode};

pub(super) fn option(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>, inherited: bool) {
    let Some(name) = args.first() else {
        cx.diags.error(line, "option: нужно имя опции");
        return;
    };
    let rest = &args[1..];
    match name.text.as_str() {
        "httpchk" => {
            if !p.is_backend() {
                if !inherited {
                    cx.diags.error(line, "option httpchk не допускается в секции frontend: проверки задаются в backend");
                }
                return;
            }
            match httpchk_args(rest) {
                Ok((method, uri, version_warn)) => {
                    if version_warn {
                        cx.diags.warn(
                            line,
                            "option httpchk: версия HTTP в проверке не переносится",
                        );
                    }
                    p.check = Some(Check::Http { method, uri, line });
                }
                Err(msg) => cx.diags.error(line, msg),
            }
        }
        "tcp-check" => p.check = Some(Check::Tcp { line }),
        "forwardfor" => cx.diags.warn(
            line,
            "option forwardfor не нужна: UniProxy всегда добавляет X-Forwarded-For",
        ),
        "mysql-check" | "pgsql-check" | "ldap-check" | "ssl-hello-chk" => {
            wire_check(p, &name.text, rest, line, cx, inherited)
        }
        "smtpchk" | "redis-check" | "ssl-hello" => {
            cx.diags.error(
                line,
                format!("option {}: тип проверки не переносится", name.text),
            );
        }
        "accept-invalid-http-request" | "accept-invalid-http-response" => cx.diags.error(
            line,
            format!(
                "option {}: ослабляет проверку HTTP, UniProxy такого не делает",
                name.text
            ),
        ),
        "redispatch" | "allbackups" => cx.diags.warn(
            line,
            format!(
                "option {} не переносится: повтор на другой сервер задаёт retries",
                name.text
            ),
        ),
        "tcpka" | "srvtcpka" | "clitcpka" => cx
            .diags
            .warn(line, format!("option {} не переносится", name.text)),
        "dontlognull"
        | "httplog"
        | "tcplog"
        | "http-keep-alive"
        | "http-server-close"
        | "httpclose"
        | "forceclose"
        | "abortonclose"
        | "log-health-checks"
        | "logasap"
        | "dontlog-normal"
        | "http-use-htx"
        | "tcp-smart-accept"
        | "tcp-smart-connect"
        | "splice-auto"
        | "splice-request"
        | "splice-response"
        | "nolinger"
        | "contstats"
        | "socket-stats"
        | "independent-streams"
        | "http-no-delay"
        | "http-pretend-keepalive"
        | "http-buffer-request"
        | "http-ignore-probes"
        | "h1-case-adjust-bogus-client"
        | "http-restrict-req-hdr-names" => cx.diags.warn(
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

/// `option mysql-check`, `pgsql-check`, `ldap-check`, `ssl-hello-chk`: the backend's check kind.
fn wire_check(p: &mut Proxy, name: &str, rest: &[Word], line: usize, cx: &mut Ctx<'_>, inherited: bool) {
    if !p.is_backend() {
        if !inherited {
            cx.diags.error(line, format!("option {name} не допускается в секции frontend: проверки задаются в backend"));
        }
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
        ("ldap-check" | "ssl-hello-chk", _) => return Err(format!("option {name}: лишние аргументы не переносятся")),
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

pub(super) fn no_option(p: &mut Proxy, rest: &[Word], line: usize, cx: &mut Ctx<'_>) {
    match rest.first().map(|w| w.text.as_str()) {
        Some("httpchk") | Some("tcp-check") => p.check = None,
        Some(other) => cx.diags.warn(
            line,
            format!("no option {other} не переносится: на поведение маршрутов не влияет"),
        ),
        None => cx.diags.error(line, "no option: нужно имя опции"),
    }
}
