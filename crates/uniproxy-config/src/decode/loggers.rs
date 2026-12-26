//! Block `loggers`: named lists of syslog targets, for `log to <name>` and `do-log to <name>`.
//! Each list is written like `log.targets`: the same directive, the same checks.

use crate::error::Diags;
use crate::model::*;
use crate::syntax::{Kind, Node};

use super::log::decode_log_targets;
use super::util::{block, valid_ident};

/// `loggers: { <name>: ["udp@10.0.0.5:514 local0 info"] }`.
pub(super) fn decode_loggers(d: &mut Diags, node: &Node) -> Option<Vec<(String, Vec<RuleText>)>> {
    let mut out: Vec<(String, Vec<RuleText>)> = Vec::new();
    for item in block(d, node)? {
        if !valid_ident(&item.key) {
            d.err(item.key_pos, format!("недопустимое имя loggers \"{}\"", item.key), Some("буквы, цифры, _ . -".into()));
            continue;
        }
        if out.iter().any(|(name, _)| *name == item.key) {
            d.err(item.key_pos, format!("loggers \"{}\" уже объявлен", item.key), None);
            continue;
        }
        let Some(targets) = decode_log_targets(d, &item.value) else { continue };
        if targets.is_empty() {
            d.err(item.key_pos, format!("loggers \"{}\" пуст", item.key), Some("укажите хотя бы одну цель".into()));
            continue;
        }
        out.push((item.key.clone(), targets));
    }
    Some(out)
}

/// The names of a `to` list (`to: [a, b]`, or `to: a` with one name); each keeps its place, so an
/// unknown name is an error at its line.
pub(super) fn decode_logger_names(d: &mut Diags, node: &Node) -> Option<Vec<RuleText>> {
    let items: Vec<&Node> = match &node.kind {
        Kind::Seq(items) => items.iter().collect(),
        _ => vec![node],
    };
    let mut out = Vec::new();
    for item in items {
        let name = super::util::text(d, item)?;
        if !valid_ident(name) {
            d.err(item.pos, format!("недопустимое имя loggers \"{name}\""), None);
            return None;
        }
        out.push(RuleText { text: name.to_string(), file: d.file().to_string(), line: item.pos.line, col: item.pos.col });
    }
    Some(out)
}

/// Every `to` name must be a `loggers` section; the error is at the line that names it.
pub(super) fn check_logger_names<'a>(d: &mut Diags, loggers: &[(String, Vec<RuleText>)], names: impl IntoIterator<Item = &'a RuleText>) {
    for n in names {
        if !loggers.iter().any(|(name, _)| *name == n.text) {
            let pos = crate::error::Pos { line: n.line, col: n.col };
            d.err(pos, format!("log to: нет секции loggers \"{}\"", n.text), Some("объявите её в loggers на верхнем уровне".into()));
        }
    }
}
