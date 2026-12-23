//! The body of a `healthcheck NAME` section (HAProxy 12.9): `type KIND ARGS`, then the rules of
//! that kind. Its rules are the rules of a backend's check, so they are read the same way.

use super::check_vars::{is_var_rule, var_rule};
use super::checks::Check;
use super::check_more::{http_check, tcp_check};
use super::option::option;
use super::{Ctx, Proxy};
use crate::lexer::Word;
use crate::sections::Directive;

/// The kinds of `type` that tcpcheck.c accepts and that we can run.
const TYPES: &[&str] = &["tcp-check", "httpchk", "ssl-hello-chk", "smtpchk", "pgsql-check", "redis-check", "mysql-check", "ldap-check"];

/// One directive of the section.
pub(super) fn directive(p: &mut Proxy, d: &Directive, cx: &mut Ctx<'_>) {
    let kw = d.words[0].text.as_str();
    let args = &d.words[1..];
    let line = d.line;
    match kw {
        "type" => type_of(p, args, line, cx),
        "http-check" | "tcp-check" if is_var_rule(args.first()) => var_rule(p, d, kw == "http-check", cx),
        "http-check" | "tcp-check" => {
            let fits = matches!((&p.check, kw), (Some(Check::Http { .. }), "http-check") | (Some(Check::Tcp { .. }), "tcp-check"));
            if p.check.is_none() {
                cx.diags.error(line, format!("{kw}: сначала должна быть директива type"));
            } else if !fits {
                cx.diags.error(line, format!("{kw}: правило не подходит к виду проверки этой секции"));
            } else if kw == "http-check" {
                http_check(p, args, line, cx);
            } else {
                tcp_check(p, args, line, cx);
            }
        }
        other => cx.diags.error(line, format!("директива \"{other}\" не допускается в секции healthcheck: в ней type, http-check и tcp-check")),
    }
}

fn type_of(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    if p.check.is_some() {
        cx.diags.error(line, "healthcheck: вид проверки (type) уже задан");
        return;
    }
    let Some(kind) = args.first() else {
        cx.diags.error(line, "type: нужен вид проверки");
        return;
    };
    match kind.text.as_str() {
        "spop-check" => cx.diags.error(line, "healthcheck: type spop-check не переносится"),
        name if TYPES.contains(&name) => {
            if name == "tcp-check" && args.len() > 1 {
                cx.diags.error(line, "type tcp-check: лишние аргументы не переносятся");
            } else {
                option(p, args, line, cx, false);
            }
        }
        other => cx.diags.error(line, format!("healthcheck: неизвестный вид проверки \"{other}\"")),
    }
}
