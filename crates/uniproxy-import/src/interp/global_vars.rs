//! The global `set-var` and `set-var-fmt`: `proc.` variables that have their value before the
//! first request. They become `set_vars`.

use super::Ctx;
use super::logging::GlobalOpts;
use crate::lexer::Word;

/// One global `set-var` (or `set-var-fmt`): the full name and what it is set to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetVar {
    pub name: String,
    pub value: SetValue,
    pub line: usize,
}

/// The expression of `set-var`, or the log-format string of `set-var-fmt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetValue {
    Expr(String),
    Fmt(String),
}

/// Handles `set-var` and `set-var-fmt` of the global section. `false`: not one of them.
pub fn global(g: &mut GlobalOpts, kw: &str, args: &[Word], line: usize, cx: &mut Ctx<'_>) -> bool {
    let fmt = match kw {
        "set-var" => false,
        "set-var-fmt" => true,
        _ => return false,
    };
    let Some((name, value)) = args.split_first() else {
        cx.diags.error(line, format!("{kw}: нужны имя переменной и значение"));
        return true;
    };
    if !name.text.strip_prefix("proc.").is_some_and(|rest| !rest.is_empty()) {
        cx.diags.error(line, format!("{kw}: \"{}\" — в глобальной секции только область proc.", name.text));
        return true;
    }
    if value.is_empty() {
        cx.diags.error(line, format!("{kw}: нужно значение"));
        return true;
    }
    let text = value.iter().map(|w| w.text.as_str()).collect::<Vec<_>>().join(" ");
    let value = if fmt { SetValue::Fmt(text) } else { SetValue::Expr(text) };
    g.set_vars.push(SetVar { name: name.text.clone(), value, line });
    true
}
