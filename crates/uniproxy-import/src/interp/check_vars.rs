//! `set-var`, `set-var-fmt` and `unset-var` of `tcp-check` and `http-check`: the variables of a
//! check. The value is the rest of the line, read from the source so that quotes stay.

use super::{Ctx, Proxy};
use crate::lexer::Word;
use crate::sections::Directive;
use uniproxy_config::model::{TcpStep, VarAction, VarCond, VarValue};

/// Whether the first word after `tcp-check` or `http-check` is a variable rule.
pub(super) fn is_var_rule(first: Option<&Word>) -> bool {
    first.is_some_and(|w| w.text.starts_with("set-var(") || w.text.starts_with("set-var-fmt(") || w.text.starts_with("unset-var("))
}

/// The rule `d` (`tcp-check set-var(check.x) EXPR` or `http-check ...`).
pub(super) fn var_rule(p: &mut Proxy, d: &Directive, http: bool, cx: &mut Ctx<'_>) {
    let line = d.line;
    let Some(kw) = d.words.get(1).map(|w| w.text.as_str()) else { return };
    let Some((verb, rest)) = kw.split_once('(') else { return };
    let Some(inside) = rest.strip_suffix(')') else {
        cx.diags.error(line, format!("{verb}(...): нет закрывающей скобки"));
        return;
    };
    let mut parts = inside.split(',').map(str::trim);
    let name = parts.next().unwrap_or("");
    if let Err(msg) = check_name(name) {
        cx.diags.error(line, msg);
        return;
    }
    let mut conds = Vec::new();
    for c in parts {
        match cond(c) {
            Some(c) => conds.push(c),
            None => {
                cx.diags.error(line, format!("{verb}({name}): условие \"{c}\" не переносится"));
                return;
            }
        }
    }
    let value_words = &d.words[2.min(d.words.len())..];
    let action = match verb {
        "unset-var" => {
            if !conds.is_empty() || !value_words.is_empty() {
                cx.diags.error(line, "unset-var: лишние аргументы не переносятся");
                return;
            }
            VarAction::Unset { name: name.to_string() }
        }
        "set-var" | "set-var-fmt" => {
            if value_words.is_empty() {
                cx.diags.error(line, format!("{verb}: нужно значение"));
                return;
            }
            let value = if verb == "set-var" {
                VarValue::Expr(d.tail(2).to_string())
            } else if let [one] = value_words {
                VarValue::Fmt(one.text.clone())
            } else {
                VarValue::Fmt(d.tail(2).trim_matches('"').to_string())
            };
            VarAction::Set { name: name.to_string(), conds, value }
        }
        _ => return,
    };
    if !http {
        p.checks.tcp_steps.push((TcpStep::Var(action), line));
        return;
    }
    if !p.checks.expect.is_empty() || p.checks.sent.is_some() {
        cx.diags.error(line, "http-check set-var после send или expect не переносится: UniProxy задаёт переменные до запроса");
        return;
    }
    p.checks.vars.push((action, line));
}

/// `check.x` or `proc.x`. A session, transaction or request variable has no meaning in a check.
fn check_name(name: &str) -> Result<(), String> {
    let Some((scope, rest)) = name.split_once('.') else {
        return Err(format!("переменная \"{name}\": нужна область check. или proc."));
    };
    match scope {
        "check" | "proc" if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-') => Ok(()),
        "check" | "proc" => Err(format!("переменная \"{name}\": неверное имя")),
        other => Err(format!("переменная \"{name}\": область {other} в проверке не переносится")),
    }
}

fn cond(c: &str) -> Option<VarCond> {
    Some(match c {
        "ifexists" => VarCond::IfExists,
        "ifnotexists" => VarCond::IfNotExists,
        "ifset" => VarCond::IfSet,
        "ifnotset" => VarCond::IfNotSet,
        "ifempty" => VarCond::IfEmpty,
        "ifnotempty" => VarCond::IfNotEmpty,
        "ifgt" => VarCond::IfGt,
        "iflt" => VarCond::IfLt,
        _ => return None,
    })
}
