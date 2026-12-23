//! `to[].proxy_v2`.

use crate::error::Diags;
use crate::model::{ProxyProtocol, ProxyV2, RuleText};
use crate::syntax::{Entry, Node};
use crate::value::{self, ValueError};

use super::util::{block, fields, get, report, string_list, text, typed};

pub(crate) const SEND: &[&str] = &["tls", "tls_cn", "tls_cipher", "cert_sig_alg", "cert_key_alg", "authority", "checksum", "unique_id"];

/// `send_proxy` and `proxy_v2` of one server; `default` is the version that the listener gives.
/// Only a header of version 2 has room for more than the addresses, so `proxy_v2` asks for it.
pub(super) fn decode_introduction(d: &mut Diags, entries: &[Entry], default: ProxyProtocol) -> Option<(ProxyProtocol, Option<ProxyV2>)> {
    let said = match get(entries, "send_proxy") {
        Some(e) => Some(typed(d, &e.value, value::parse_proxy_protocol)?),
        None => None,
    };
    let Some(e) = get(entries, "proxy_v2") else { return Some((said.unwrap_or(default), None)) };
    let more = decode_proxy_v2(d, &e.value)?;
    match said {
        None | Some(ProxyProtocol::V2) => Some((ProxyProtocol::V2, Some(more))),
        Some(_) => {
            d.err(e.key_pos, "proxy_v2 без заголовка версии 2 ничего не делает", Some("send_proxy: v2".into()));
            None
        }
    }
}

fn decode_proxy_v2(d: &mut Diags, node: &Node) -> Option<ProxyV2> {
    let entries = fields(d, node, &["send", "fields"])?;
    let mut p = ProxyV2::default();
    if let Some(e) = get(entries, "send") {
        for (name, pos) in string_list(d, &e.value, "названий полей")? {
            match name.as_str() {
                "tls" => {}
                "tls_cn" => p.tls_cn = true,
                "tls_cipher" => p.tls_cipher = true,
                "cert_sig_alg" => p.cert_sig_alg = true,
                "cert_key_alg" => p.cert_key_alg = true,
                "authority" => p.authority = true,
                "checksum" => p.checksum = true,
                "unique_id" => p.unique_id = true,
                _ => {
                    d.err(pos, format!("неизвестное поле \"{name}\""), Some(format!("допустимо: {}", SEND.join(", "))));
                    return None;
                }
            }
            // The last four are inside of the field on TLS.
            p.tls |= name.starts_with("tls") || name.starts_with("cert_");
        }
    }
    if let Some(e) = get(entries, "fields") {
        for e in block(d, &e.value)? {
            let kind = report(d, e.key_pos, parse_kind(&e.key))?;
            if p.fields.iter().any(|(k, _)| *k == kind) {
                d.err(e.key_pos, format!("поле {kind:#04x} задано дважды"), None);
                return None;
            }
            let format = text(d, &e.value)?;
            p.fields.push((kind, RuleText { text: format.to_string(), file: d.file().to_string(), line: e.value.pos.line, col: e.value.pos.col }));
        }
    }
    if p == ProxyV2::default() {
        d.err(node.pos, "proxy_v2 пуст", Some("send: [tls, authority] или fields: { 0x20: \"%[src]\" }".into()));
        return None;
    }
    Some(p)
}

/// `0x20` or `32`. The checksum is not for a format to say: a wrong one makes the header invalid.
fn parse_kind(s: &str) -> Result<u8, ValueError> {
    const CHECKSUM: u8 = 0x03;
    let kind = match s.strip_prefix("0x") {
        Some(hex) => u8::from_str_radix(hex, 16),
        None => s.parse(),
    };
    match kind {
        Ok(CHECKSUM) => Err(ValueError { message: "контрольную сумму считает прокси".into(), hint: Some("send: [checksum]".into()) }),
        Ok(kind) => Ok(kind),
        Err(_) => Err(ValueError { message: format!("неверный тип поля \"{s}\""), hint: Some("число от 0 до 255, например 0x20".into()) }),
    }
}
