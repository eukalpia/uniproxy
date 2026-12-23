//! Правила проверки здоровья: `expect`, шаги TCP и агентская проверка.

use std::time::Duration;

use crate::error::Diags;
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};
use crate::value;

use super::util::{LIST_MSG, block, fields, get, required, text, typed};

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
        let Some((comment, rule)) = with_comment(d, all) else { continue };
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
            out.push(HttpRule { negate, test, comment });
        }
    }
    Some(out)
}

fn decode_header_test(d: &mut Diags, node: &Node) -> Option<HttpTest> {
    let entries = fields(d, node, &["name", "value"])?;
    let name = required(d, entries, node.pos, "name")?;
    let name = text(d, name)?;
    if name.is_empty() {
        d.err(node.pos, "имя заголовка не может быть пустым", None);
        return None;
    }
    let value = match get(entries, "value") {
        Some(e) => Some(text(d, &e.value)?.to_string()),
        None => None,
    };
    Some(HttpTest::Header { name: name.to_string(), value })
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
        let [entry] = entries else {
            d.err(item.pos, "шаг tcp задаётся одним ключом", Some("send, send_binary или expect".into()));
            return None;
        };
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
            "connect" => {
                d.err(
                    entry.key_pos,
                    "шаг connect пока не поддерживается",
                    Some("порт и TLS проверки берутся из сервера".into()),
                );
                return None;
            }
            other => {
                d.err(entry.key_pos, format!("неизвестный шаг \"{other}\""), Some("допустимо: send, send_binary, expect".into()));
                return None;
            }
        };
        out.push(step);
    }
    Some(out)
}

/// The `comment` of a rule, and the keys that are the rule.
fn with_comment<'a>(d: &mut Diags, all: &'a [Entry]) -> Option<(Option<String>, Vec<&'a Entry>)> {
    let comment = match get(all, "comment") {
        Some(e) => Some(text(d, &e.value)?.to_string()),
        None => None,
    };
    Some((comment, all.iter().filter(|e| e.key != "comment").collect()))
}

/// `expect: {string|rstring|binary: ..., comment: ...}`.
fn decode_tcp_expect(d: &mut Diags, node: &Node) -> Option<TcpStep> {
    let all = block(d, node)?;
    let (comment, rule) = with_comment(d, all)?;
    let [entry] = rule.as_slice() else {
        d.err(node.pos, "expect задаётся одним ключом", Some("string, rstring или binary; необязательно comment".into()));
        return None;
    };
    let expect = match entry.key.as_str() {
        "string" => TcpExpect::String(text(d, &entry.value)?.as_bytes().to_vec()),
        "rstring" => TcpExpect::RString(regex_text(d, &entry.value)?),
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
            d.err(entry.key_pos, format!("неизвестный expect \"{other}\""), Some("допустимо: string, rstring, binary".into()));
            return None;
        }
    };
    Some(TcpStep::Expect(expect, comment))
}

/// `agent: {port, inter, send}`. `inter` по умолчанию 2s, как у HAProxy `agent-inter`.
pub(super) fn decode_agent(d: &mut Diags, node: &Node) -> Option<AgentCheck> {
    let entries = fields(d, node, &["port", "inter", "send"])?;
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
    Some(AgentCheck { port, inter, send })
}
