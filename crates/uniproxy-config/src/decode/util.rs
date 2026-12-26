//! Общие помощники разбора: ключи, скаляры, блоки, сообщения об ошибках.

use std::path::PathBuf;

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};
use crate::value::{self, ValueError};

const NULL_MSG: &str = "значение не может быть пустым";
const NULL_HINT: &str = "удалите ключ или укажите значение";
const NO_QUOTES_MSG: &str = "значение должно быть без кавычек";
const BLOCK_MSG: &str = "ожидался блок вида ключ: значение";
pub(super) const LIST_MSG: &str = "ожидался список";
const BOOL_MSG: &str = "ожидалось true или false";
const BOOL_HINT: &str = "в YAML 1.2 yes, no, on и off — это строки; используйте true или false";

/// Longest key measured for "did you mean?" suggestions.
const MAX_HINT_KEY: usize = 64;

/// Сколько правок превращают один ключ в другой: вставка, удаление, замена или перестановка
/// соседних букв (`tsl` и `tls` отличаются на одну).
/// The hint asks only for distances up to two, so long keys and pairs whose lengths differ by more
/// are rejected without allocating.
fn edit_distance(a: &str, b: &str) -> usize {
    let mut ac = ['\0'; MAX_HINT_KEY];
    let mut alen = 0usize;
    for ch in a.chars() {
        if alen == MAX_HINT_KEY {
            return usize::MAX;
        }
        ac[alen] = ch;
        alen += 1;
    }
    let mut bc = ['\0'; MAX_HINT_KEY];
    let mut blen = 0usize;
    for ch in b.chars() {
        if blen == MAX_HINT_KEY {
            return usize::MAX;
        }
        bc[blen] = ch;
        blen += 1;
    }
    if alen.abs_diff(blen) > 2 {
        return usize::MAX;
    }
    let mut r0 = [0usize; MAX_HINT_KEY + 1];
    let mut r1 = [0usize; MAX_HINT_KEY + 1];
    let mut r2 = [0usize; MAX_HINT_KEY + 1];
    let (mut prev2, mut prev1, mut cur) = (&mut r0[..=blen], &mut r1[..=blen], &mut r2[..=blen]);
    for (j, slot) in prev1.iter_mut().enumerate() {
        *slot = j;
    }
    for i in 1..=alen {
        cur[0] = i;
        for j in 1..=blen {
            let replaced = prev1[j - 1] + usize::from(ac[i - 1] != bc[j - 1]);
            let swapped = if i > 1 && j > 1 && ac[i - 1] == bc[j - 2] && ac[i - 2] == bc[j - 1] {
                prev2[j - 2] + 1
            } else {
                usize::MAX
            };
            cur[j] = replaced.min(swapped).min(prev1[j] + 1).min(cur[j - 1] + 1);
        }
        // Rotate the three stack rows without copying.
        std::mem::swap(&mut prev2, &mut prev1);
        std::mem::swap(&mut prev1, &mut cur);
    }
    prev1[blen]
}

/// Узел-блок: пары ключ-значение. Ошибки типа сообщаются здесь.
pub(super) fn block<'n>(d: &mut Diags, node: &'n Node) -> Option<&'n [Entry]> {
    match &node.kind {
        Kind::Map(entries) => Some(entries),
        Kind::Invalid => None,
        Kind::Null => {
            null_error(d, node);
            None
        }
        Kind::Scalar { .. } | Kind::Seq(_) => {
            d.err(node.pos, BLOCK_MSG, None);
            None
        }
    }
}

/// Блок с проверкой ключей: неизвестные ключи дают ошибку с подсказкой.
pub(super) fn fields<'n>(d: &mut Diags, node: &'n Node, allowed: &[&str]) -> Option<&'n [Entry]> {
    let entries = block(d, node)?;
    for entry in entries {
        if !allowed.contains(&entry.key.as_str()) {
            unknown_key(d, entry, allowed);
        }
    }
    Some(entries)
}

/// The one of `names` that `word` is a misspelling of.
pub(super) fn nearest<'a>(word: &str, names: &[&'a str]) -> Option<&'a str> {
    let best = names.iter().map(|n| (edit_distance(word, n), *n)).min_by_key(|(dist, _)| *dist);
    best.filter(|(dist, _)| *dist <= 2).map(|(_, name)| name)
}

fn unknown_key(d: &mut Diags, entry: &Entry, allowed: &[&str]) {
    let hint = match nearest(&entry.key, allowed) {
        Some(name) => format!("может быть, \"{name}\"?"),
        None => format!("допустимые ключи: {}", allowed.join(", ")),
    };
    d.err(
        entry.key_pos,
        format!("неизвестный ключ \"{}\"", entry.key),
        Some(hint),
    );
}

pub(super) fn get<'n>(entries: &'n [Entry], key: &str) -> Option<&'n Entry> {
    entries.iter().find(|e| e.key == key)
}

/// Обязательный ключ. Ошибка ставится на блок-родитель.
pub(super) fn required<'n>(d: &mut Diags, entries: &'n [Entry], parent: Pos, key: &str) -> Option<&'n Node> {
    match get(entries, key) {
        Some(e) => Some(&e.value),
        None => {
            d.err(
                parent,
                format!("обязательный ключ \"{key}\" отсутствует"),
                None,
            );
            None
        }
    }
}

pub(super) fn null_error(d: &mut Diags, node: &Node) {
    d.err(node.pos, NULL_MSG, Some(NULL_HINT.into()));
}

/// Скаляр любого стиля. `msg` — текст ошибки для блока или списка.
fn scalar<'n>(d: &mut Diags, node: &'n Node, msg: &str) -> Option<(&'n str, bool)> {
    match &node.kind {
        Kind::Scalar { text, quoted } => Some((text.as_str(), *quoted)),
        Kind::Null => {
            null_error(d, node);
            None
        }
        Kind::Invalid => None,
        Kind::Seq(_) | Kind::Map(_) => {
            d.err(node.pos, msg, None);
            None
        }
    }
}

/// Строка любого стиля.
pub(super) fn text<'n>(d: &mut Diags, node: &'n Node) -> Option<&'n str> {
    scalar(d, node, "ожидалась строка").map(|(t, _)| t)
}

/// Значение, которое должно быть без кавычек: `true`, числа.
pub(super) fn plain<'n>(d: &mut Diags, node: &'n Node, msg: &str) -> Option<&'n str> {
    let (t, quoted) = scalar(d, node, msg)?;
    if quoted {
        d.err(node.pos, NO_QUOTES_MSG, None);
        return None;
    }
    Some(t)
}

/// Строка, которую разбирает функция из модуля `value` (или своя).
pub(super) fn typed<T>(
    d: &mut Diags,
    node: &Node,
    parse: impl Fn(&str) -> Result<T, ValueError>,
) -> Option<T> {
    let t = text(d, node)?;
    report(d, node.pos, parse(t))
}

/// Значение без кавычек, которое разбирает функция.
pub(super) fn plain_typed<T>(
    d: &mut Diags,
    node: &Node,
    msg: &str,
    parse: impl Fn(&str) -> Result<T, ValueError>,
) -> Option<T> {
    let t = plain(d, node, msg)?;
    report(d, node.pos, parse(t))
}

pub(super) fn report<T>(d: &mut Diags, pos: Pos, r: Result<T, ValueError>) -> Option<T> {
    match r {
        Ok(v) => Some(v),
        Err(e) => {
            d.err(pos, e.message, e.hint);
            None
        }
    }
}

pub(super) fn bool_value(d: &mut Diags, node: &Node) -> Option<bool> {
    let t = plain(d, node, BOOL_MSG)?;
    match t {
        "true" => Some(true),
        "false" => Some(false),
        "yes" | "Yes" | "YES" | "no" | "No" | "NO" | "on" | "On" | "ON" | "off" | "Off" | "OFF"
        | "y" | "Y" | "n" | "N" => {
            d.err(node.pos, BOOL_MSG, Some(BOOL_HINT.into()));
            None
        }
        _ => {
            d.err(node.pos, BOOL_MSG, None);
            None
        }
    }
}

/// Целое число без знака, без ведущих нулей.
pub(super) fn parse_count(s: &str) -> Result<u64, ValueError> {
    let not_int = || ValueError {
        message: "ожидалось целое число".into(),
        hint: None,
    };
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(not_int());
    }
    if s.len() > 1 && s.starts_with('0') {
        return Err(ValueError {
            message: format!("ведущие нули недопустимы: \"{s}\""),
            hint: Some(format!("напишите {}", s.trim_start_matches('0'))),
        });
    }
    s.parse::<u64>().map_err(|_| ValueError {
        message: format!("число слишком большое: \"{s}\""),
        hint: None,
    })
}

pub(super) fn validate_email(s: &str) -> Result<String, ValueError> {
    let ok = match s.split_once('@') {
        Some((local, domain)) => {
            !local.is_empty()
                && !domain.contains('@')
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
                && !s.chars().any(char::is_whitespace)
        }
        None => false,
    };
    if ok {
        Ok(s.to_string())
    } else {
        Err(ValueError {
            message: format!("неверный email \"{s}\""),
            hint: None,
        })
    }
}

pub(super) fn path_text(d: &mut Diags, node: &Node) -> Option<PathBuf> {
    let t = text(d, node)?;
    if t.is_empty() {
        d.err(node.pos, "путь не может быть пустым", None);
        return None;
    }
    if t.chars().any(char::is_control) {
        d.err(node.pos, "в пути не может быть управляющих символов", None);
        return None;
    }
    Some(PathBuf::from(t))
}

pub(super) fn valid_ident(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// A list of plain strings, with their positions.
pub(super) fn string_list(d: &mut Diags, node: &Node, what: &str) -> Option<Vec<(String, Pos)>> {
    let items = match &node.kind {
        Kind::Seq(items) => items,
        Kind::Invalid => return None,
        _ => {
            d.err(node.pos, LIST_MSG, None);
            return None;
        }
    };
    if items.is_empty() {
        d.err(node.pos, format!("список {what} пуст"), None);
        return None;
    }
    let mut out = Vec::new();
    for item in items {
        out.push((text(d, item)?.to_string(), item.pos));
    }
    Some(out)
}

/// Whether `s` is a token of HTTP (RFC 9110, 5.6.2).
fn is_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// Whether `t` is a type of content: `text/html`, `text/*` for all of a kind, or `*/*` for all. Anywhere else a `*`
/// would stand for nothing.
fn is_content_type(t: &str) -> bool {
    let plain = |s: &str| is_token(s) && !s.contains('*');
    t.split_once('/').is_some_and(|(kind, sub)| (plain(kind) && (sub == "*" || plain(sub))) || (kind, sub) == ("*", "*"))
}

/// `types`: types of content (`text/html`, `text/*`), in lower case.
pub(super) fn content_types(d: &mut Diags, node: &Node) -> Option<Vec<String>> {
    let (mut out, mut ok) = (Vec::new(), true);
    for (t, pos) in string_list(d, node, "types")? {
        if is_content_type(&t) {
            out.push(t.to_ascii_lowercase());
        } else {
            d.err(pos, format!("неверный тип содержимого \"{t}\""), Some("вида text/html, text/* или application/json".into()));
            ok = false;
        }
    }
    ok.then_some(out)
}

pub(super) fn plain_or_text_balance(d: &mut Diags, node: &Node) -> Option<Balance> {
    typed(d, node, value::parse_balance)
}

/// Текст без управляющих символов (для значений, которые уйдут в заголовок или журнал).
pub(super) fn has_ctl(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// Имя HTTP-заголовка (токен): буквы, цифры, `-` и `_`.
pub(super) fn valid_header_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Framing, hop-by-hop, and routing headers that the proxy owns itself and must not be
/// overwritten by metadata options such as `send_name_header` or `unique_id.header`.
pub(super) fn is_reserved_header(s: &str) -> bool {
    [
        "host",
        "connection",
        "content-length",
        "keep-alive",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ]
    .iter()
    .any(|h| s.eq_ignore_ascii_case(h))
}
