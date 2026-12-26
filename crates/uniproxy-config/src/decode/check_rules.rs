//! Правила проверки здоровья: `expect`, шаги TCP и агентская проверка.

use std::time::Duration;

use crate::error::Diags;
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};
use crate::value;

use super::util::{LIST_MSG, block, bool_value, fields, get, parse_count, plain_typed, required, text, typed};

/// `expect`: список правил. Каждое правило — блок с одним ключом; префикс `!` инвертирует.
pub(super) fn decode_expect(d: &mut Diags, node: &Node) -> Option<Vec<HttpRule>> {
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
        let Some(all) = block(d, item) else { continue };
        let Some((comment, opts, rule)) = rule_keys(d, all) else { continue };
        let [entry] = rule.as_slice() else {
            d.err(
                item.pos,
                "правило expect задаётся одним ключом (и необязательным comment)",
                Some("например {status: \"200-399\"} или {\"!string\": \"down\"}".into()),
            );
            continue;
        };
        let (negate, key) = match entry.key.strip_prefix('!') {
            Some(k) => (true, k),
            None => (false, entry.key.as_str()),
        };
        let test = match key {
            "status" => text(d, &entry.value).and_then(|t| match crate::health_parse::parse_status_list(t) {
                Ok(v) => Some(HttpTest::Status(v)),
                Err(m) => {
                    d.err(entry.value.pos, m, None);
                    None
                }
            }),
            "rstatus" => regex_text(d, &entry.value).map(HttpTest::RStatus),
            "string" => text(d, &entry.value).and_then(|t| {
                if t.is_empty() {
                    d.err(entry.value.pos, "пустая строка для string", None);
                    return None;
                }
                Some(HttpTest::String(t.as_bytes().to_vec()))
            }),
            "rstring" => regex_text(d, &entry.value).map(HttpTest::RString),
            "header" => decode_header_test(d, &entry.value),
            _ => {
                d.err(
                    entry.key_pos,
                    format!("неизвестное правило \"{key}\""),
                    Some("допустимо: status, rstatus, string, rstring, header; префикс \"!\" инвертирует".into()),
                );
                None
            }
        };
        if let Some(test) = test {
            out.push(HttpRule { negate, test, comment, opts });
        }
    }
    Some(out)
}

/// `header: {name: x, value: y}`. `name_beg`, `value_reg` and the like compare in another way.
fn decode_header_test(d: &mut Diags, node: &Node) -> Option<HttpTest> {
    const KEYS: &[&str] = &[
        "name", "name_beg", "name_end", "name_sub", "name_reg", "value", "value_beg", "value_end", "value_sub", "value_reg", "whole",
    ];
    let entries = fields(d, node, KEYS)?;
    let Some(name) = decode_pattern(d, node, entries, "name")? else {
        d.err(node.pos, "header: нужно имя", Some("name, name_beg, name_end, name_sub или name_reg".into()));
        return None;
    };
    if name.text.is_empty() {
        d.err(node.pos, "имя заголовка не может быть пустым", None);
        return None;
    }
    let value = decode_pattern(d, node, entries, "value")?;
    let whole = match get(entries, "whole") {
        Some(e) => bool_value(d, &e.value)?,
        None => false,
    };
    Some(HttpTest::Header { name, value, whole })
}

/// The one of `key`, `key_beg`, `key_end`, `key_sub`, `key_reg` that is there. `None`: an error.
fn decode_pattern(d: &mut Diags, node: &Node, entries: &[Entry], key: &str) -> Option<Option<Pattern>> {
    let mut found = None;
    for (how, suffix) in PatternHow::ALL {
        let Some(e) = get(entries, &format!("{key}{suffix}")) else { continue };
        let text = if how == PatternHow::Regex { regex_text(d, &e.value)? } else { text(d, &e.value)?.to_string() };
        if found.replace(Pattern { how, text }).is_some() {
            d.err(node.pos, format!("{key}: нужен только один вид сравнения"), None);
            return None;
        }
    }
    Some(found)
}

fn regex_text(d: &mut Diags, node: &Node) -> Option<String> {
    let t = text(d, node)?;
    match crate::health_parse::validate_regex(t) {
        Ok(()) => Some(t.to_string()),
        Err(m) => {
            d.err(node.pos, m, None);
            None
        }
    }
}

/// `tcp`: шаги `{send: ...}`, `{send_binary: hex}`, `{expect: {string|rstring|binary: ...}}`.
pub(super) fn decode_tcp_steps(d: &mut Diags, node: &Node) -> Option<Vec<TcpStep>> {
    let items = match &node.kind {
        Kind::Seq(items) => items,
        Kind::Invalid => return None,
        _ => {
            d.err(node.pos, LIST_MSG, None);
            return None;
        }
    };
    if items.is_empty() {
        d.err(node.pos, "список tcp пуст", None);
        return None;
    }
    let mut out = Vec::new();
    for item in items {
        let entries = block(d, item)?;
        // A comment stands beside what is sent. (An `expect` has its own inside.)
        let (said, step): (Vec<&Entry>, Vec<&Entry>) = entries.iter().partition(|e| e.key == "comment");
        let [entry] = step[..] else {
            d.err(item.pos, "шаг tcp задаётся одним ключом", Some("send, send_binary или expect".into()));
            return None;
        };
        if let Some(e) = said.first() {
            if !entry.key.starts_with("send") {
                d.err(e.key_pos, "comment рядом с шагом бывает только у send", Some("у expect он внутри: expect: {string: …, comment: …}".into()));
                return None;
            }
            out.push(TcpStep::Comment(text(d, &e.value)?.to_string()));
        }
        let step = match entry.key.as_str() {
            "send" => {
                let t = text(d, &entry.value)?;
                match crate::health_parse::parse_escaped(t) {
                    Ok(b) => TcpStep::Send(b),
                    Err(m) => {
                        d.err(entry.value.pos, m, None);
                        return None;
                    }
                }
            }
            "send_binary" => {
                let t = text(d, &entry.value)?;
                match crate::health_parse::parse_hex(t) {
                    Ok(b) => TcpStep::Send(b),
                    Err(m) => {
                        d.err(entry.value.pos, m, None);
                        return None;
                    }
                }
            }
            "expect" => decode_tcp_expect(d, &entry.value)?,
            "send_fmt" => {
                let t = text(d, &entry.value)?;
                match crate::health_parse::parse_escaped(t).map(String::from_utf8) {
                    Ok(Ok(f)) => TcpStep::SendFmt(f),
                    _ => {
                        d.err(entry.value.pos, "send_fmt: формат должен быть текстом в UTF-8", None);
                        return None;
                    }
                }
            }
            "send_binary_fmt" => TcpStep::SendBinaryFmt(text(d, &entry.value)?.to_string()),
            "set_var" | "unset_var" => TcpStep::Var(decode_var_action(d, &entry.key, &entry.value)?),
            "connect" => {
                d.err(
                    entry.key_pos,
                    "шаг connect пока не поддерживается",
                    Some("порт и TLS проверки берутся из сервера".into()),
                );
                return None;
            }
            other => {
                d.err(
                    entry.key_pos,
                    format!("неизвестный шаг \"{other}\""),
                    Some("допустимо: send, send_binary, send_fmt, send_binary_fmt, expect, set_var, unset_var".into()),
                );
                return None;
            }
        };
        out.push(step);
    }
    Some(out)
}

/// `set_var: {name, expr | fmt, cond}` or `unset_var: name`: a variable action of a check.
/// The name is `check.x` or `proc.x`; `cond` is one condition or a list of them.
pub(super) fn decode_var_action(d: &mut Diags, key: &str, node: &Node) -> Option<VarAction> {
    if key == "unset_var" {
        return Some(VarAction::Unset { name: var_name(d, node)? });
    }
    let entries = fields(d, node, &["name", "expr", "fmt", "cond"])?;
    let name_node = required(d, entries, node.pos, "name")?;
    let name = var_name(d, name_node)?;
    let value = match (get(entries, "expr"), get(entries, "fmt")) {
        (Some(e), None) => VarValue::Expr(text(d, &e.value)?.to_string()),
        (None, Some(e)) => VarValue::Fmt(text(d, &e.value)?.to_string()),
        _ => {
            d.err(node.pos, "set_var: нужен один из ключей expr или fmt", None);
            return None;
        }
    };
    let conds = match get(entries, "cond") {
        None => Vec::new(),
        Some(e) => decode_conds(d, &e.value)?,
    };
    Some(VarAction::Set { name, conds, value })
}

/// `check.x` or `proc.x`. Other scopes have no meaning in a check.
fn var_name(d: &mut Diags, node: &Node) -> Option<String> {
    let t = text(d, node)?;
    let Some((scope, name)) = t.split_once('.') else {
        d.err(node.pos, format!("переменная \"{t}\": нужна область check. или proc."), None);
        return None;
    };
    if scope == "txn" || scope == "req" || scope == "res" {
        d.err(node.pos, format!("переменная \"{t}\": в проверке область {scope} не переносится"), Some("допустимо: check., proc., sess.".into()));
        return None;
    }
    if !matches!(scope, "check" | "proc" | "sess") || !super::util::valid_ident(name) {
        d.err(node.pos, format!("переменная \"{t}\": нужны check.имя, sess.имя или proc.имя"), Some(super::track::NAME_HINT.into()));
        return None;
    }
    Some(t.to_string())
}

fn decode_conds(d: &mut Diags, node: &Node) -> Option<Vec<VarCond>> {
    let names: Vec<&Node> = match &node.kind {
        Kind::Seq(items) => items.iter().collect(),
        _ => vec![node],
    };
    let mut out = Vec::new();
    for n in names {
        let t = text(d, n)?;
        let cond = match t {
            "ifexists" => VarCond::IfExists,
            "ifnotexists" => VarCond::IfNotExists,
            "ifset" => VarCond::IfSet,
            "ifnotset" => VarCond::IfNotSet,
            "ifempty" => VarCond::IfEmpty,
            "ifnotempty" => VarCond::IfNotEmpty,
            "ifgt" => VarCond::IfGt,
            "iflt" => VarCond::IfLt,
            other => {
                d.err(n.pos, format!("неизвестное условие \"{other}\""), Some("допустимо: ifexists, ifnotexists, ifset, ifnotset, ifempty, ifnotempty, ifgt, iflt".into()));
                return None;
            }
        };
        out.push(cond);
    }
    Some(out)
}

/// `vars` of an HTTP check: the variable actions, in order, before the request.
pub(super) fn decode_vars(d: &mut Diags, node: &Node) -> Option<Vec<VarAction>> {
    let items = match &node.kind {
        Kind::Seq(items) => items,
        _ => {
            d.err(node.pos, LIST_MSG, None);
            return None;
        }
    };
    let mut out = Vec::new();
    for item in items {
        let entries = block(d, item)?;
        let [entry] = entries else {
            d.err(item.pos, "действие с переменной задаётся одним ключом", Some("set_var или unset_var".into()));
            return None;
        };
        if entry.key != "set_var" && entry.key != "unset_var" {
            d.err(entry.key_pos, format!("неизвестное действие \"{}\"", entry.key), Some("допустимо: set_var, unset_var".into()));
            return None;
        }
        out.push(decode_var_action(d, &entry.key, &entry.value)?);
    }
    Some(out)
}

/// The `comment` and the options of a rule (`min_recv`, `on_match`, `on_mismatch`), and the keys
/// that are the rule.
fn rule_keys<'a>(d: &mut Diags, all: &'a [Entry]) -> Option<(Option<String>, ExpectOpts, Vec<&'a Entry>)> {
    let comment = match get(all, "comment") {
        Some(e) => Some(text(d, &e.value)?.to_string()),
        None => None,
    };
    let min_recv = match get(all, "min_recv") {
        Some(e) => {
            let n = plain_typed(d, &e.value, "ожидалось число байт", parse_count)?;
            if n > MIN_RECV_LIMIT {
                d.err(e.value.pos, format!("min_recv не больше {MIN_RECV_LIMIT}: дальше ответ не читается"), None);
                return None;
            }
            Some(n as u32)
        }
        None => None,
    };
    let mut drains = |key: &str| match get(all, key) {
        None => Some(false),
        Some(e) if text(d, &e.value)? == "drain" => Some(true),
        Some(e) => {
            d.err(e.value.pos, format!("{key}: допустимо только drain"), Some("без ключа совпадение — успех, несовпадение — сбой".into()));
            None
        }
    };
    let opts = ExpectOpts { min_recv, drain_on_match: drains("on_match")?, drain_on_mismatch: drains("on_mismatch")? };
    let rest = all.iter().filter(|e| !matches!(e.key.as_str(), "comment" | "min_recv" | "on_match" | "on_mismatch")).collect();
    Some((comment, opts, rest))
}

/// As much of a reply as a check looks at.
const MIN_RECV_LIMIT: u64 = 16 * 1024;

/// `expect: {string|rstring|binary: ..., comment: ...}`.
fn decode_tcp_expect(d: &mut Diags, node: &Node) -> Option<TcpStep> {
    let all = block(d, node)?;
    let (comment, opts, rule) = rule_keys(d, all)?;
    let [entry] = rule.as_slice() else {
        d.err(node.pos, "expect задаётся одним ключом", Some("string, rstring или binary; необязательно comment".into()));
        return None;
    };
    let (negate, key) = match entry.key.strip_prefix('!') {
        Some(key) => (true, key),
        None => (false, entry.key.as_str()),
    };
    let expect = match key {
        "string" => TcpExpect::String(text(d, &entry.value)?.as_bytes().to_vec()),
        "rstring" => TcpExpect::RString(regex_text(d, &entry.value)?),
        "rbinary" => TcpExpect::RBinary(regex_text(d, &entry.value)?),
        "string-lf" => TcpExpect::StringLf(text(d, &entry.value)?.to_string()),
        "binary-lf" => TcpExpect::BinaryLf(text(d, &entry.value)?.to_string()),
        "binary" => {
            let t = text(d, &entry.value)?;
            match crate::health_parse::parse_hex(t) {
                Ok(b) => TcpExpect::Binary(b),
                Err(m) => {
                    d.err(entry.value.pos, m, None);
                    return None;
                }
            }
        }
        other => {
            d.err(entry.key_pos, format!("неизвестный expect \"{other}\""), Some("допустимо: string, rstring, binary, rbinary, string-lf, binary-lf; префикс \"!\" инвертирует".into()));
            return None;
        }
    };
    let expect = if negate { TcpExpect::Not(Box::new(expect)) } else { expect };
    Some(TcpStep::Expect(expect, comment, opts))
}

/// `agent: {port, inter, send}`. `inter` по умолчанию 2s, как у HAProxy `agent-inter`.
pub(super) fn decode_agent(d: &mut Diags, node: &Node) -> Option<AgentCheck> {
    let entries = fields(d, node, &["addr", "port", "inter", "send"])?;
    let addr = match get(entries, "addr") {
        Some(e) => Some(super::health::check_addr(d, &e.value)?),
        None => None,
    };
    let port_node = required(d, entries, node.pos, "port")?;
    let port = typed(d, port_node, value::parse_port)?;
    let inter = match get(entries, "inter") {
        Some(e) => {
            let v = typed(d, &e.value, value::parse_duration)?;
            if v.is_zero() {
                d.err(e.value.pos, "inter должен быть больше 0", None);
                return None;
            }
            v
        }
        None => Duration::from_secs(2),
    };
    let send = match get(entries, "send") {
        Some(e) => {
            let t = text(d, &e.value)?;
            match crate::health_parse::parse_escaped(t) {
                Ok(b) => Some(b),
                Err(m) => {
                    d.err(e.value.pos, m, None);
                    return None;
                }
            }
        }
        None => None,
    };
    Some(AgentCheck { addr, port, inter, send })
}
