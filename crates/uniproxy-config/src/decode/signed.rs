//! `signed` of sites and routes.

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};
use crate::value::ValueError;

use super::util::{bool_value, fields, get, parse_count, plain_typed, required, string_list, text, typed, valid_ident};

const KEYS: &[&str] = &["keys", "place", "name", "prefix", "client", "md5", "args"];

const MOST_KEYS: usize = 8;
/// Of the text for MD5.
const LONGEST: usize = 1024;

/// What the text for MD5 may have in it.
const PIECES: &[(&str, LinkText)] = &[
    ("expires", LinkText::Expires),
    ("uri", LinkText::Uri),
    ("path", LinkText::Path),
    ("target", LinkText::Target),
    ("host", LinkText::Host),
    ("client", LinkText::Client),
    ("key", LinkText::Key),
];

/// `off` or a block.
pub(super) fn decode_signed(d: &mut Diags, node: &Node) -> Option<SignedUse> {
    if matches!(&node.kind, Kind::Scalar { text, .. } if text == "off") {
        return Some(SignedUse::Off);
    }
    let entries = fields(d, node, KEYS)?;
    let md5 = get(entries, "md5");
    let keys = required(d, entries, node.pos, "keys").and_then(|n| decode_keys(d, n, md5.is_none()));
    let form = match md5 {
        Some(e) => decode_md5(d, entries, &e.value),
        None => decode_hmac(d, entries),
    };
    Some(SignedUse::On(Signed { keys: keys?, form: form? }))
}

/// One key or several. A message never shows one.
fn decode_keys(d: &mut Diags, node: &Node, hmac: bool) -> Option<Vec<LinkKey>> {
    let texts = match &node.kind {
        Kind::Scalar { .. } => vec![(text(d, node)?.to_owned(), node.pos)],
        _ => string_list(d, node, "keys")?,
    };
    if texts.len() > MOST_KEYS {
        d.err(node.pos, format!("keys: не больше {MOST_KEYS} ключей"), None);
        return None;
    }
    let keys: Vec<Option<LinkKey>> = texts.iter().map(|(text, pos)| decode_key(d, text, *pos, hmac)).collect();
    keys.into_iter().collect()
}

fn decode_key(d: &mut Diags, text: &str, pos: Pos, hmac: bool) -> Option<LinkKey> {
    let source = if let Some(path) = text.strip_prefix("file:") {
        if path.is_empty() || path.chars().any(char::is_control) {
            d.err(pos, "keys: после file: нужен путь к файлу с ключом", None);
            return None;
        }
        KeySource::File(path.into())
    } else {
        let value = match text.strip_prefix("env:") {
            Some(var) => match std::env::var(var) {
                Ok(value) => value,
                Err(_) => {
                    d.err(pos, format!("переменная окружения {var} не задана"), None);
                    return None;
                }
            },
            None => text.to_owned(),
        };
        if let Err(wrong) = LinkKey::check(value.as_bytes(), hmac) {
            d.err(pos, format!("keys: {wrong}"), Some("например: openssl rand -hex 32".into()));
            return None;
        }
        KeySource::Text(Secret(value))
    };
    Some(LinkKey { source, file: d.file().to_string(), line: pos.line, col: pos.col })
}

fn decode_hmac(d: &mut Diags, entries: &[Entry]) -> Option<LinkForm> {
    if let Some(e) = get(entries, "args") {
        d.err(e.key_pos, "args: только вместе с md5", Some("имя параметра задаёт name".into()));
        return None;
    }
    let name = match get(entries, "name") {
        Some(e) => decode_name(d, &e.value),
        None => Some("sign".to_owned()),
    };
    let place = match get(entries, "place") {
        None => name.map(LinkPlace::Query),
        Some(e) => match text(d, &e.value)? {
            "query" => name.map(LinkPlace::Query),
            "cookie" => name.map(LinkPlace::Cookie),
            "path" => {
                if let Some(e) = get(entries, "name") {
                    d.err(e.key_pos, "name: у подписи в пути нет имени", None);
                    return None;
                }
                Some(LinkPlace::Path)
            }
            other => {
                d.err(e.value.pos, format!("place: \"{other}\""), Some("query, cookie или path".into()));
                None
            }
        },
    };
    let prefix = match get(entries, "prefix") {
        None => Some(None),
        Some(e) => plain_typed(d, &e.value, "ожидалось целое число", |s| match parse_count(s)? {
            n @ 1..=16 => Ok(Some(n as u8)),
            _ => Err(ValueError { message: "prefix: сколько первых сегментов пути подписано, от 1 до 16".into(), hint: None }),
        }),
    };
    let client = match get(entries, "client") {
        None => Some(false),
        Some(e) => bool_value(d, &e.value),
    };
    Some(LinkForm::Hmac { place: place?, prefix: prefix?, client: client? })
}

fn decode_md5(d: &mut Diags, entries: &[Entry], node: &Node) -> Option<LinkForm> {
    let mut ok = true;
    for e in entries.iter().filter(|e| ["place", "name", "prefix", "client"].contains(&e.key.as_str())) {
        d.err(e.key_pos, format!("ключ \"{}\" нельзя использовать вместе с md5", e.key), Some("что подписано, говорит сам текст md5; имена параметров задаёт args".into()));
        ok = false;
    }
    let pieces = typed(d, node, parse_text);
    let args = match get(entries, "args") {
        None => Some(["md5".to_owned(), "expires".to_owned()]),
        Some(e) => match string_list(d, &e.value, "args")?.as_slice() {
            [(signature, _), (expires, _)] if valid_ident(signature) && valid_ident(expires) && signature != expires => Some([signature.clone(), expires.clone()]),
            _ => {
                d.err(e.value.pos, "args: два разных имени параметров", Some("подпись и срок, например [md5, expires]".into()));
                None
            }
        },
    };
    let [signature, expires] = args?;
    ok.then_some(LinkForm::Md5 { text: pieces?, signature, expires })
}

fn decode_name(d: &mut Diags, node: &Node) -> Option<String> {
    let name = text(d, node)?;
    if valid_ident(name) {
        return Some(name.to_owned());
    }
    d.err(node.pos, format!("неверное имя \"{name}\""), Some("буквы, цифры, _, - и точка, до 64 символов".into()));
    None
}

fn parse_text(s: &str) -> Result<Vec<LinkText>, ValueError> {
    let wrong = |message: String| ValueError { message, hint: Some(format!("известны {}", PIECES.iter().map(|(name, _)| format!("{{{name}}}")).collect::<Vec<_>>().join(", "))) };
    if s.len() > LONGEST {
        return Err(wrong(format!("md5: текст длиннее {LONGEST} байт")));
    }
    let (mut out, mut rest) = (Vec::new(), s);
    while let Some(open) = rest.find('{') {
        let (plain, piece) = rest.split_at(open);
        if !plain.is_empty() {
            out.push(LinkText::Plain(plain.to_owned()));
        }
        let Some((name, after)) = piece[1..].split_once('}') else { return Err(wrong("md5: \"{\" без \"}\"".into())) };
        let Some((_, known)) = PIECES.iter().find(|(known, _)| *known == name) else { return Err(wrong(format!("md5: неизвестно {{{name}}}"))) };
        out.push(known.clone());
        rest = after;
    }
    if !rest.is_empty() {
        out.push(LinkText::Plain(rest.to_owned()));
    }
    // Without the key anybody could sign, and without the path one signature would open everything.
    if !out.contains(&LinkText::Key) {
        return Err(wrong("md5: в тексте нет {key}".into()));
    }
    if ![LinkText::Uri, LinkText::Path, LinkText::Target].iter().any(|path| out.contains(path)) {
        return Err(wrong("md5: в тексте нет {uri}, {path} или {target}".into()));
    }
    Ok(out)
}
