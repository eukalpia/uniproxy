//! Блок `log`: формат, теги и цели syslog.

use std::path::PathBuf;
use uniproxy_syslog::{Format, LogDirective};

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};

use super::loggers::decode_logger_names;
use super::rules::decode_rule_list;
use super::util::{block, bool_value, fields, get, text, valid_ident};

const LOG_KEYS: &[&str] = &["access", "format", "tcp_format", "error_format", "separate_errors", "tag", "targets", "to", "send_hostname", "format_sd", "fields"];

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
                Some(path) if path.chars().any(char::is_control) => {
                    d.err(e.value.pos, "в пути не может быть управляющих символов", None);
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
    let error_format = match get(entries, "error_format") {
        Some(e) => decode_format(d, &e.value, &[]),
        None => Some(LogFormat::Default),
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
    let to = match get(entries, "to") {
        Some(e) => decode_logger_names(d, &e.value),
        None => Some(Vec::new()),
    };
    let send_hostname = match get(entries, "send_hostname") {
        Some(e) => decode_send_hostname(d, &e.value),
        None => Some(SendHostname::Default),
    };
    let format_sd = match get(entries, "format_sd") {
        Some(e) => decode_format_sd(d, &e.value, targets.as_deref()).map(Some),
        None => Some(None),
    };
    Some(LogConfig {
        access: access?,
        format: format?,
        tcp_format: tcp_format?,
        error_format: error_format?,
        separate_errors: separate_errors?,
        tag: tag?,
        targets: targets?,
        to: to?,
        send_hostname: send_hostname?,
        format_sd: format_sd?,
        fields: fields_of(d, entries)?,
    })
}

/// `default` (the run node or the system name), `off`, or the name written in the header.
fn decode_send_hostname(d: &mut Diags, node: &Node) -> Option<SendHostname> {
    let t = text(d, node)?;
    match t {
        "default" => Some(SendHostname::Default),
        "off" => Some(SendHostname::Off),
        name if valid_hostname(name) => Some(SendHostname::Name(name.to_string())),
        _ => {
            d.err(
                node.pos,
                format!("недопустимое имя узла \"{t}\""),
                Some("допустимы default, off или имя из печатных ASCII-знаков без пробелов, до 255".into()),
            );
            None
        }
    }
}

/// A header field of RFC 5424 (HOSTNAME): printable ASCII without spaces, at most 255 bytes.
fn valid_hostname(name: &str) -> bool {
    (1..=255).contains(&name.len()) && name.bytes().all(|b| (0x21..0x7f).contains(&b))
}

const FORMAT_SD_MAX: usize = 4096;

/// `log.format_sd`: the text must be structured data of RFC 5424, which starts with `[`.
fn decode_format_sd(d: &mut Diags, node: &Node, targets: Option<&[RuleText]>) -> Option<String> {
    let t = text(d, node)?;
    if !t.starts_with('[') {
        d.err(
            node.pos,
            "format_sd должен начинаться с [ (structured data RFC 5424)",
            Some("например \"[exampleSDID@1234 bytes=\\\"%B\\\"]\"".into()),
        );
        return None;
    }
    if t.len() > FORMAT_SD_MAX || t.bytes().any(|b| b < 0x20 || b == 0x7f) {
        d.err(node.pos, format!("format_sd: до {FORMAT_SD_MAX} байт, без управляющих знаков"), None);
        return None;
    }
    let wanted = |t: &RuleText| LogDirective::parse(&t.text).is_ok_and(|t| t.format == Format::Rfc5424);
    if targets.is_some_and(|all| !all.iter().any(wanted)) {
        d.err(
            node.pos,
            "format_sd ни на что не влияет: ни одна цель в targets не пишет в формате rfc5424",
            Some("например targets: [\"udp@10.0.0.5:514 format rfc5424 local0\"]".into()),
        );
        return None;
    }
    Some(t.to_string())
}

/// `default`, `json`, one of the `known` formats of HAProxy, or a log-format string.
pub(super) fn decode_format(d: &mut Diags, node: &Node, known: &[&str]) -> Option<LogFormat> {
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

/// The format of a `log_profiles` line: as [`decode_format`], and also a plain text with a space in it
/// (a line of its own that has no `%`-alias). A single word that is not a name stays an error.
pub(super) fn decode_profile_format(d: &mut Diags, node: &Node, known: &[&str]) -> Option<LogFormat> {
    let t = text(d, node)?;
    match t {
        "default" => Some(LogFormat::Default),
        "json" => Some(LogFormat::Json),
        t if known.contains(&t) || t.contains('%') || t.contains(char::is_whitespace) => Some(LogFormat::Haproxy(t.to_string())),
        other => {
            d.err(
                node.pos,
                format!("недопустимое значение \"{other}\""),
                Some(format!(
                    "допустимо: default, json, {} или строка log-format HAProxy с %-псевдонимами; текст из нескольких слов пишется как есть (если это опечатка в имени формата, поправьте её)",
                    known.join(", ")
                )),
            );
            None
        }
    }
}

/// Syslog tag used when `log.tag` is not set.
pub(super) const DEFAULT_LOG_TAG: &str = "uniproxy";
const LOG_TAG_MAX: usize = 32;

pub(super) fn decode_log_tag(d: &mut Diags, node: &Node) -> Option<String> {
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
pub(super) fn decode_log_targets(d: &mut Diags, node: &Node) -> Option<Vec<RuleText>> {
    let items = decode_rule_list(d, node)?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let pos = Pos {
            line: item.line,
            col: item.col,
        };
        match LogDirective::parse(&item.text) {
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

const SITE_LOG_KEYS: &[&str] = &["targets", "to", "global", "tag", "format", "error_format", "format_sd", "fields"];

/// The `log` key of a site or TCP listener: `off`, `global`, or a block with the keys of `SiteLog`.
pub(super) fn decode_site_log(d: &mut Diags, node: &Node) -> Option<SiteLog> {
    if let Kind::Scalar { .. } = node.kind {
        return match text(d, node)? {
            "off" => Some(SiteLog { off: true, ..SiteLog::default() }),
            "global" => Some(SiteLog { global: true, ..SiteLog::default() }),
            other => {
                d.err(
                    node.pos,
                    format!("недопустимое значение log \"{other}\""),
                    Some("допустимы off, global или блок с targets, tag, format, error_format, format_sd".into()),
                );
                None
            }
        };
    }
    let entries = fields(d, node, SITE_LOG_KEYS)?;
    let targets = match get(entries, "targets") {
        Some(e) => decode_log_targets(d, &e.value),
        None => Some(Vec::new()),
    };
    let global = match get(entries, "global") {
        Some(e) => bool_value(d, &e.value),
        None => Some(false),
    };
    let tag = match get(entries, "tag") {
        Some(e) => decode_log_tag(d, &e.value).map(Some),
        None => Some(None),
    };
    let format = match get(entries, "format") {
        Some(e) => decode_format(d, &e.value, &["httplog", "httpslog", "tcplog", "clf"]).map(Some),
        None => Some(None),
    };
    let error_format = match get(entries, "error_format") {
        Some(e) => decode_format(d, &e.value, &[]).map(Some),
        None => Some(None),
    };
    let to = match get(entries, "to") {
        Some(e) => decode_logger_names(d, &e.value),
        None => Some(Vec::new()),
    };
    let targets = targets?;
    // Without own targets the global ones may have rfc5424; they are not known here.
    let own = (!targets.is_empty()).then_some(targets.as_slice());
    let format_sd = match get(entries, "format_sd") {
        Some(e) => decode_format_sd(d, &e.value, own).map(Some),
        None => Some(None),
    };
    Some(SiteLog {
        off: false,
        global: global?,
        targets,
        tag: tag?,
        format: format?,
        error_format: error_format?,
        format_sd: format_sd?,
        to: to?,
        fields: fields_of(d, entries)?,
    })
}

/// The fields that the lines have by themselves (`uniproxy_log::JSON_FIELDS`).
const TAKEN: [&str; 14] =
    ["ts", "client", "frontend", "backend", "server", "method", "path", "status", "bytes_in", "bytes_out", "datagrams_in", "datagrams_out", "duration_us", "termination"];
const MOST_FIELDS: usize = 32;
const LONGEST_FIELD: usize = 1024;

/// `fields: { name: format }`.
fn fields_of(d: &mut Diags, entries: &[Entry]) -> Option<Vec<(String, RuleText)>> {
    let Some(e) = get(entries, "fields") else { return Some(Vec::new()) };
    let fields = block(d, &e.value)?;
    if fields.len() > MOST_FIELDS {
        d.err(e.value.pos, format!("fields: не больше {MOST_FIELDS} полей"), None);
        return None;
    }
    let (mut out, mut ok) = (Vec::with_capacity(fields.len()), true);
    for f in fields {
        if !valid_ident(&f.key) || TAKEN.contains(&f.key.as_str()) {
            let hint = if TAKEN.contains(&f.key.as_str()) { "такое поле у строки уже есть" } else { "допустимы буквы, цифры, _, - и точка, до 64 символов" };
            d.err(f.key_pos, format!("fields: имя \"{}\"", f.key), Some(hint.into()));
            ok = false;
        }
        match text(d, &f.value) {
            Some(t) if t.len() <= LONGEST_FIELD => out.push((f.key.clone(), RuleText { text: t.to_owned(), file: d.file().to_string(), line: f.value.pos.line, col: f.value.pos.col })),
            Some(_) => {
                d.err(f.value.pos, format!("fields: формат длиннее {LONGEST_FIELD} байт"), None);
                ok = false;
            }
            None => ok = false,
        }
    }
    ok.then_some(out)
}

/// `fields` are for lines in the format `json`: where there are none, they would be lost without a word.
pub(super) fn check_fields(d: &mut Diags, log: &LogConfig, sites: &[Site], tcp: &[(TcpListener, Pos)]) {
    let mut lost = |fields: &[(String, RuleText)]| {
        if let Some((_, first)) = fields.first() {
            d.err(Pos { line: first.line, col: first.col }, "fields: ни одна строка этого журнала не пишется в формате json", Some("добавьте format: json; в своём формате поле пишется прямо в нём: %{+json}o %(имя)[...]".into()));
        }
    };
    let own = sites.iter().filter_map(|s| Some((s.log.as_ref()?, &log.format)));
    let own: Vec<_> = own.chain(tcp.iter().filter_map(|(t, _)| Some((t.log.as_ref()?, &log.tcp_format)))).collect();
    let is_json = |(own, global): &(&SiteLog, &LogFormat)| *own.format.as_ref().unwrap_or(global) == LogFormat::Json;
    own.iter().filter(|own| !is_json(own)).for_each(|(own, _)| lost(&own.fields));
    if log.format != LogFormat::Json && log.tcp_format != LogFormat::Json && !own.iter().any(is_json) {
        lost(&log.fields);
    }
}
