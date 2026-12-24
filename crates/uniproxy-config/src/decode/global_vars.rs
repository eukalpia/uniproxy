//! `set_vars` of the top level: the `proc.` variables that have a value before the first request.

use crate::error::Diags;
use crate::model::{GlobalVar, VarValue};
use crate::syntax::{Kind, Node};

use super::util::{LIST_MSG, fields, get, required, text, valid_ident};

/// `set_vars: [ { name: proc.x, expr: ... } | { name: proc.x, fmt: ... } ]`.
pub(super) fn decode_global_vars(d: &mut Diags, node: &Node) -> Option<Vec<GlobalVar>> {
    let items = match &node.kind {
        Kind::Seq(items) => items,
        Kind::Invalid => return None,
        _ => {
            d.err(node.pos, LIST_MSG, None);
            return None;
        }
    };
    let mut out = Vec::new();
    for item in items {
        let entries = fields(d, item, &["name", "expr", "fmt"])?;
        let name_node = required(d, entries, item.pos, "name")?;
        let name = text(d, name_node)?.to_string();
        let well = name.strip_prefix("proc.").is_some_and(valid_ident);
        if !well {
            d.err(name_node.pos, format!("переменная \"{name}\": нужно proc.имя, без других областей"), Some("до первого запроса существует только область proc.".into()));
            return None;
        }
        let value = match (get(entries, "expr"), get(entries, "fmt")) {
            (Some(e), None) => VarValue::Expr(text(d, &e.value)?.to_string()),
            (None, Some(e)) => VarValue::Fmt(text(d, &e.value)?.to_string()),
            _ => {
                d.err(item.pos, "set_vars: нужен один из ключей expr или fmt", None);
                return None;
            }
        };
        out.push(GlobalVar { name, value });
    }
    Some(out)
}
