//! Блок `log`: формат, теги и цели syslog.

use std::path::PathBuf;
use uniproxy_syslog::{Destination, LogDirective};

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::Node;

use super::rules::decode_rule_list;
use super::util::{bool_value, fields, get, text};

const LOG_KEYS: &[&str] = &["access", "format", "tcp_format", "separate_errors", "tag", "targets"];

pub(super) fn decode_log(d: &mut Diags, node: &Node) -> Option<LogConfig> {
    let entries = fields(d, node, LOG_KEYS)?;
    let access = match get(entries, "access") {
        Some(e) => {
            let t = text(d, &e.value);
            match t {
                Some("stdout") => Some(AccessLog::Stdout),
                Some("stderr") => Some(AccessLog::Stderr),
                Some("off") => Some(AccessLog::Off),
                Some("") | None => {
                    if t.is_some() {
                        d.err(e.value.pos, "путь не может быть пустым", None);
                    }
                    None
                }
                Some(path) => Some(AccessLog::File(PathBuf::from(path))),
            }
        }
        None => Some(AccessLog::Stdout),
    };
    let format = match get(entries, "format") {
        Some(e) => decode_format(d, &e.value, &["httplog", "httpslog", "tcplog", "clf"]),
        None => Some(LogFormat::Default),
    };
    let tcp_format = match get(entries, "tcp_format") {
        Some(e) => decode_format(d, &e.value, &["tcplog", "clf"]),
        None => format.as_ref().map(LogFormat::for_tcp),
    };
    let separate_errors = match get(entries, "separate_errors") {
        Some(e) => bool_value(d, &e.value),
        None => Some(false),
    };
    let tag = match get(entries, "tag") {
        Some(e) => decode_log_tag(d, &e.value),
        None => Some(DEFAULT_LOG_TAG.to_string()),
    };
    let targets = match get(entries, "targets") {
        Some(e) => decode_log_targets(d, &e.value),
        None => Some(Vec::new()),
    };
    Some(LogConfig {
        access: access?,
        format: format?,
        tcp_format: tcp_format?,
        separate_errors: separate_errors?,
        tag: tag?,
        targets: targets?,
    })
}

/// `default`, `json`, one of the `known` formats of HAProxy, or a log-format string.
fn decode_format(d: &mut Diags, node: &Node, known: &[&str]) -> Option<LogFormat> {
    match text(d, node)? {
        "default" => Some(LogFormat::Default),
        "json" => Some(LogFormat::Json),
        t if known.contains(&t) || t.contains('%') => Some(LogFormat::Haproxy(t.to_string())),
        other => {
            d.err(
                node.pos,
                format!("недопустимое значение \"{other}\""),
                Some(format!("допустимо: default, json, {} или строка log-format HAProxy с %-псевдонимами", known.join(", "))),
            );
            None
        }
    }
}

/// Syslog tag used when `log.tag` is not set.
pub(super) const DEFAULT_LOG_TAG: &str = "uniproxy";
const LOG_TAG_MAX: usize = 32;

fn decode_log_tag(d: &mut Diags, node: &Node) -> Option<String> {
    let t = text(d, node)?;
    let ok = !t.is_empty()
        && t.len() <= LOG_TAG_MAX
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    if !ok {
        d.err(
            node.pos,
            format!("недопустимый тег журнала \"{t}\""),
            Some(format!(
                "допустимы буквы, цифры, _ . - (до {LOG_TAG_MAX} знаков)"
            )),
        );
        return None;
    }
    Some(t.to_string())
}

const LOG_TARGET_HINT: &str =
    "как директива log в HAProxy без слова log, например \"udp@10.0.0.5:514 local0 info\"";

/// `log.targets`: each item is checked with the syslog crate's own parser, so every error the
/// directive can produce is reported here with the file, line and column of the item.
fn decode_log_targets(d: &mut Diags, node: &Node) -> Option<Vec<RuleText>> {
    let items = decode_rule_list(d, node)?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let pos = Pos {
            line: item.line,
            col: item.col,
        };
        match LogDirective::parse(&item.text) {
            Ok(dir) if matches!(dir.destination, Destination::Ring(_)) => d.err(
                pos,
                "цель ring@ недоступна для журнала доступа",
                Some("допустимы udp@, tcp@, unix:, /путь, stdout, stderr".into()),
            ),
            Ok(_) => out.push(item),
            Err(e) => d.err(
                pos,
                format!("неверная директива log: {e}"),
                Some(LOG_TARGET_HINT.into()),
            ),
        }
    }
    Some(out)
}
