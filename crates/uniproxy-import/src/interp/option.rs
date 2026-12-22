//! Директивы `option` и `no option`: проверки и поведение, которое не переносится.

use super::checks::{httpchk_args, Check};
use super::{Ctx, Proxy};
use crate::lexer::Word;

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
        "ssl-hello-chk" | "smtpchk" | "mysql-check" | "pgsql-check" | "redis-check"
        | "ldap-check" | "ssl-hello" => {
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
