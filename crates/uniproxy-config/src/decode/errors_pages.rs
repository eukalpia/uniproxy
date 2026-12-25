//! Страницы ошибок: `http_errors` и `errorfile`/`errorloc`.

use crate::error::Diags;
use crate::model::*;
use crate::syntax::{Kind, Node};

use super::util::{block, fields, get, has_ctl, path_text, required, text, valid_header_name, valid_ident};

const ERRORLOC_KEYS: &[&str] = &["loc", "code"];
const ERROR_TEXT_KEYS: &[&str] = &["text", "content_type", "headers"];

fn codes_list() -> String {
    ERROR_CODES.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")
}

/// `http_errors: { <имя>: { <код>: <файл> | { loc, code } } }`.
pub(super) fn decode_http_errors(d: &mut Diags, node: &Node) -> Vec<HttpErrors> {
    let Some(entries) = block(d, node) else {
        return Vec::new();
    };
    let mut out: Vec<HttpErrors> = Vec::new();
    for entry in entries {
        if !valid_ident(&entry.key) {
            d.err(
                entry.key_pos,
                format!("неверное имя секции \"{}\"", entry.key),
                Some("допустимы буквы, цифры, '_', '-' и '.'".into()),
            );
            continue;
        }
        if out.iter().any(|s| s.name == entry.key) {
            d.err(entry.key_pos, format!("секция \"{}\" уже объявлена", entry.key), None);
            continue;
        }
        let Some(items) = decode_error_entries(d, &entry.value) else {
            continue;
        };
        out.push(HttpErrors {
            name: entry.key.clone(),
            entries: items,
            file: d.file().to_string(),
            line: entry.key_pos.line,
        });
    }
    out
}

/// Страницы ошибок одного блока: `{ <код>: <файл> | { loc: <url>, code: 302|303 } }`.
/// Повтор кода в блоке: побеждает последний (как у HAProxy).
pub(super) fn decode_error_entries(d: &mut Diags, node: &Node) -> Option<Vec<ErrorEntry>> {
    let entries = block(d, node)?;
    let mut out = Vec::new();
    for e in entries {
        let code = match e.key.parse::<u16>() {
            Ok(c) if ERROR_CODES.contains(&c) => c,
            _ => {
                d.err(
                    e.key_pos,
                    format!("статус \"{}\" не поддерживается", e.key),
                    Some(format!("поддерживаются: {}", codes_list())),
                );
                continue;
            }
        };
        let action = match &e.value.kind {
            Kind::Map(_) if has_key(&e.value, "text") => decode_error_text(d, &e.value).map(|(content_type, body, headers)| ErrorAction::Text { content_type, body, headers }),
            Kind::Map(_) => decode_errorloc(d, &e.value).map(|(url, code)| ErrorAction::Loc { url, code }),
            _ => path_text(d, &e.value).map(ErrorAction::File),
        };
        if let Some(action) = action {
            out.push(ErrorEntry { code, action });
        }
    }
    Some(out)
}

/// Whether a map node has the key `name`.
fn has_key(node: &Node, name: &str) -> bool {
    matches!(&node.kind, Kind::Map(entries) if entries.iter().any(|e| e.key == name))
}

/// `{ text: <body>, content_type: <тип>, headers: { <имя>: <значение> } }`: a page the proxy builds.
/// A page of text: content type, body, and the headers of the page.
type ErrorText = (String, String, Vec<(String, String)>);

fn decode_error_text(d: &mut Diags, node: &Node) -> Option<ErrorText> {
    let entries = fields(d, node, ERROR_TEXT_KEYS)?;
    let body = required(d, entries, node.pos, "text")?;
    let body = text(d, body)?.to_string();
    let ct = required(d, entries, node.pos, "content_type")?;
    let content_type = text(d, ct)?.to_string();
    if content_type.is_empty() || has_ctl(&content_type) {
        d.err(ct.pos, "content_type пуст или содержит управляющие символы", None);
        return None;
    }
    let mut headers = Vec::new();
    if let Some(e) = get(entries, "headers") {
        for h in block(d, &e.value)? {
            let value = text(d, &h.value)?;
            // The proxy writes these itself: a second copy would break the response.
            if ["content-length", "transfer-encoding", "content-type", "connection"].iter().any(|n| h.key.eq_ignore_ascii_case(n)) {
                d.err(h.key_pos, format!("заголовок \"{}\" не задаётся в странице", h.key), Some("уберите его: длину, тип и соединение ставит прокси".into()));
                return None;
            }
            if !valid_header_name(&h.key) || has_ctl(value) || value.contains('%') {
                d.err(h.key_pos, format!("заголовок \"{}\": имя или значение не переносится (значение — текст, без %)", h.key), None);
                return None;
            }
            headers.push((h.key.clone(), value.to_string()));
        }
    }
    Some((content_type, body, headers))
}

/// `{ loc: <url>, code: 302 | 303 }`: `errorloc` (302) и `errorloc303`.
fn decode_errorloc(d: &mut Diags, node: &Node) -> Option<(String, u16)> {
    let entries = fields(d, node, ERRORLOC_KEYS)?;
    let loc = required(d, entries, node.pos, "loc")?;
    let url = text(d, loc)?;
    if url.is_empty() || has_ctl(url) {
        d.err(loc.pos, "адрес перенаправления пуст или содержит управляющие символы", None);
        return None;
    }
    let code = match get(entries, "code") {
        None => 302,
        Some(e) => match text(d, &e.value)? {
            "302" => 302,
            "303" => 303,
            _ => {
                d.err(e.value.pos, "код перенаправления: 302 или 303", None);
                return None;
            }
        },
    };
    Some((url.to_string(), code))
}
