//! The PROXY header of a server: `send-proxy`, `send-proxy-v2` and what the latter says besides
//! the addresses.

use uniproxy_config::model::{ProxyProtocol, ProxyV2, RuleText};

use super::Ctx;
use super::server::next_value;
use crate::lexer::Word;

/// `send-proxy` (v1) and `send-proxy-v2` are separate flags in HAProxy.
#[derive(Debug, Clone, Default)]
pub struct Introduction {
    v1: bool,
    v2: bool,
    more: ProxyV2,
}

impl Introduction {
    pub(crate) fn is_wanted(&self) -> bool {
        self.v1 || self.v2
    }

    /// The version, and what it says besides the addresses. v2 wins when both are set.
    pub(crate) fn of_server(&self, name: &str, line: usize, cx: &mut Ctx<'_>) -> (ProxyProtocol, Option<ProxyV2>) {
        let more = Some(&self.more).filter(|m| **m != ProxyV2::default()).cloned();
        match (self.v2, self.v1) {
            (true, _) => (ProxyProtocol::V2, more),
            (false, v1) => {
                if more.is_some() {
                    cx.diags.warn(line, format!("server \"{name}\": без send-proxy-v2 параметры proxy-v2-options и set-proxy-v2-tlv-fmt ничего не делают, пропущены"));
                }
                (if v1 { ProxyProtocol::V1 } else { ProxyProtocol::Off }, None)
            }
        }
    }
}

/// Handles `opt` if it is about the PROXY header.
pub(super) fn param(p: &mut Introduction, opt: &str, args: &[Word], i: &mut usize, line: usize, cx: &mut Ctx<'_>) -> bool {
    match opt {
        "send-proxy" => p.v1 = true,
        "no-send-proxy" => p.v1 = false,
        "send-proxy-v2" => p.v2 = true,
        "send-proxy-v2-ssl" => (p.v2, p.more.tls) = (true, true),
        "send-proxy-v2-ssl-cn" => (p.v2, p.more.tls, p.more.tls_cn) = (true, true, true),
        "no-send-proxy-v2" => p.v2 = false,
        // HAProxy clears the v2 flag and SSL sub-TLVs for these too, so overriding `default-server`
        // cannot silently re-enable `PP2_TYPE_SSL` or client CN forwarding.
        "no-send-proxy-v2-ssl" | "no-send-proxy-v2-ssl-cn" => {
            p.v2 = false;
            p.more.tls = false;
            p.more.tls_cn = false;
            p.more.tls_cipher = false;
            p.more.cert_sig_alg = false;
            p.more.cert_key_alg = false;
        }
        "proxy-v2-options" => {
            for name in next_value(args, i).unwrap_or_default().split(',') {
                let m = &mut p.more;
                match name {
                    "ssl" => {}
                    "cert-cn" => m.tls_cn = true,
                    "ssl-cipher" => m.tls_cipher = true,
                    "cert-sig" => m.cert_sig_alg = true,
                    "cert-key" => m.cert_key_alg = true,
                    "authority" => m.authority = true,
                    "crc32c" => m.checksum = true,
                    "unique-id" => m.unique_id = true,
                    _ => cx.diags.error(line, format!("proxy-v2-options: неизвестная опция \"{name}\"")),
                }
                m.tls |= matches!(name, "ssl" | "cert-cn" | "ssl-cipher" | "cert-sig" | "cert-key");
            }
        }
        _ => {
            let Some(kind) = opt.strip_prefix("set-proxy-v2-tlv-fmt") else { return false };
            field(&mut p.more, kind, next_value(args, i), line, cx);
        }
    }
    true
}

/// `set-proxy-v2-tlv-fmt(<kind>) <format>`. The last of several for one type counts: nobody reads
/// a second field of the same type.
fn field(more: &mut ProxyV2, kind: &str, format: Option<String>, line: usize, cx: &mut Ctx<'_>) {
    const CHECKSUM: u8 = 0x03;
    let number = kind.strip_prefix('(').and_then(|k| k.strip_suffix(')')).and_then(number);
    match (number, format) {
        (Some(CHECKSUM), _) => cx.diags.error(line, "set-proxy-v2-tlv-fmt(0x03): контрольную сумму считает прокси: proxy-v2-options crc32c"),
        (Some(kind), Some(text)) => {
            more.fields.retain(|(k, _)| *k != kind);
            more.fields.push((kind, RuleText { text, file: String::new(), line, col: 1 }));
        }
        (None, _) => cx.diags.error(line, format!("set-proxy-v2-tlv-fmt{kind}: нужен тип поля от 0 до 255 в скобках")),
        (_, None) => cx.diags.error(line, "set-proxy-v2-tlv-fmt: нужен формат значения"),
    }
}

/// A number as `strtoul` reads it: `0x20`, `32` or `040`.
fn number(s: &str) -> Option<u8> {
    let (digits, radix) = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(hex) => (hex, 16),
        None if s.len() > 1 && s.starts_with('0') => (s, 8),
        None => (s, 10),
    };
    u8::from_str_radix(digits, radix).ok()
}
