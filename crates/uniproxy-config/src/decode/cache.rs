//! Блок `cache` сайта.

use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::{Kind, Node};
use crate::value;

use super::util::{LIST_MSG, block, bool_value, fields, get, required, text, typed};

const CACHE_KEYS: &[&str] = &["size", "max_object", "max_age", "vary", "disk", "stale", "keep", "coalesce", "slice", "valid"];
const STALE_KEYS: &[&str] = &["if_error", "while_revalidate", "max", "after", "statuses"];
const DISK_KEYS: &[&str] = &["path", "size", "max_object", "min_free"];

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

const MAX_AGE: Duration = Duration::from_secs(60);
const STALE_MAX: Duration = Duration::from_secs(7 * 24 * 3600);
const STALE_AFTER: Duration = Duration::from_secs(2);
const STALE_STATUSES: [u16; 4] = [500, 502, 503, 504];
const COALESCE_WAIT: Duration = Duration::from_secs(5);

/// Ответы с этими кодами годятся всем, кто спросит то же самое. (401, 407 и 429 — для того, кто спросил, 206,
/// 304, 412 и 416 — о полях его запроса.)
pub(crate) const CACHEABLE: [u16; 24] = [
    200, 203, 204, 300, 301, 302, 303, 307, 308, 400, 403, 404, 405, 410, 414, 451, 500, 501, 502, 503, 504, 505, 508, 511,
];

/// `cache: { size, max_object, max_age, vary, disk, stale, keep, coalesce, slice, valid }`.
pub(super) fn decode_cache(d: &mut Diags, node: &Node) -> Option<SiteCache> {
    let entries = fields(d, node, CACHE_KEYS)?;
    let size = required(d, entries, node.pos, "size").and_then(|n| typed(d, n, value::parse_size));
    let max_object = match get(entries, "max_object") {
        Some(e) => typed(d, &e.value, value::parse_size).map(Some),
        None => Some(None),
    };
    let valid = match get(entries, "valid") {
        Some(e) => decode_valid(d, &e.value),
        None => Some(Vec::new()),
    };
    let max_age = match get(entries, "max_age") {
        Some(e) => typed(d, &e.value, value::parse_duration).filter(|most| fits_max_age(d, get(entries, "valid").map(|e| &e.value), *most)),
        // Срок по коду назван явно: он и есть предел, если другого нет.
        None => Some(valid.iter().flatten().map(|(_, time)| *time).fold(MAX_AGE, Duration::max)),
    };
    let vary = match get(entries, "vary") {
        Some(e) => bool_value(d, &e.value),
        None => Some(true),
    };
    let disk = match get(entries, "disk") {
        Some(e) => decode_disk(d, &e.value).map(Some),
        None => Some(None),
    };
    let stale = match get(entries, "stale") {
        Some(e) => decode_stale(d, &e.value).map(Some),
        None => Some(None),
    };
    let keep = match get(entries, "keep") {
        Some(e) => typed(d, &e.value, value::parse_duration),
        None => Some(Duration::ZERO),
    };
    let coalesce = match get(entries, "coalesce") {
        Some(e) => decode_coalesce(d, &e.value),
        None => Some(None),
    };
    let slice = match get(entries, "slice") {
        Some(e) => typed(d, &e.value, value::parse_size).map(Some),
        None => Some(None),
    };
    let size = size?;
    let max_object = within_half(d, node.pos, max_object?, size, || ByteSize((size.0 / 256).max(1)))?;
    let (disk, slice) = (disk?, slice?);
    if let (Some(slice), Some(e)) = (slice, get(entries, "slice")) {
        check_slice(d, e.value.pos, slice, disk.as_ref().map_or(max_object, |disk| disk.max_object.max(max_object)))?;
    }
    Some(SiteCache { size, max_object, max_age: max_age?, vary: vary?, disk, stale: stale?, keep: keep?, coalesce: coalesce?, slice, valid: valid? })
}

/// Кусок хранится как отдельный ответ, вместе с заголовками.
fn check_slice(d: &mut Diags, pos: Pos, slice: ByteSize, most: ByteSize) -> Option<()> {
    const HEAD: u64 = 64 * 1024;
    if !(MIB..=256 * MIB).contains(&slice.0) {
        d.err(pos, "slice: от 1m до 256m", Some("4m подходит для видео".into()));
        return None;
    }
    if slice.0 + HEAD > most.0 {
        d.err(pos, "кусок (slice) не поместится в кеш", Some("max_object кеша в памяти или на диске должен быть хотя бы на 64k больше".into()));
        return None;
    }
    Some(())
}

/// `valid: { 200: 1h, 404: 1m, 410: own }`.
fn decode_valid(d: &mut Diags, node: &Node) -> Option<Vec<(u16, Duration)>> {
    let mut valid: Vec<(u16, Duration)> = Vec::new();
    for entry in block(d, node)? {
        let Some(status) = entry.key.parse::<u16>().ok().filter(|status| CACHEABLE.contains(status)) else {
            let all: Vec<String> = CACHEABLE.iter().map(u16::to_string).collect();
            d.err(entry.key_pos, format!("valid: ответ с кодом \"{}\" не хранится", entry.key), Some(format!("можно: {}", all.join(", "))));
            continue;
        };
        let is_own = matches!(&entry.value.kind, Kind::Scalar { text, .. } if text == "own");
        let time = if is_own { Some(Duration::ZERO) } else { typed(d, &entry.value, value::parse_duration) };
        valid.extend(time.map(|time| (status, time)));
    }
    Some(valid)
}

/// Срок из `valid`, который длиннее `max_age`, не сработал бы.
fn fits_max_age(d: &mut Diags, valid: Option<&Node>, most: Duration) -> bool {
    let Some(Node { kind: Kind::Map(entries), .. }) = valid else { return true };
    let longer = entries.iter().filter_map(|e| match &e.value.kind {
        Kind::Scalar { text, .. } => value::parse_duration(text).ok().filter(|time| *time > most).map(|_| e),
        _ => None,
    });
    let mut fits = true;
    for e in longer {
        fits = false;
        d.err(e.value.pos, format!("valid {}: срок больше max_age", e.key), Some("ответ не хранится дольше max_age: увеличьте его".into()));
    }
    fits
}

/// `stale: { if_error, while_revalidate, max, after, statuses }`.
fn decode_stale(d: &mut Diags, node: &Node) -> Option<CacheStale> {
    let entries = fields(d, node, STALE_KEYS)?;
    let mut time = |key, default| match get(entries, key) {
        Some(e) => typed(d, &e.value, value::parse_duration),
        None => Some(default),
    };
    let (if_error, while_revalidate) = (time("if_error", Duration::ZERO), time("while_revalidate", Duration::ZERO));
    let longest = STALE_MAX.max(if_error.unwrap_or_default()).max(while_revalidate.unwrap_or_default());
    let (max, after) = (time("max", longest), time("after", STALE_AFTER));
    let statuses = match get(entries, "statuses") {
        Some(e) => decode_errors(d, &e.value),
        None => Some(STALE_STATUSES.to_vec()),
    };
    Some(CacheStale { if_error: if_error?, while_revalidate: while_revalidate?, max: max?, after: after?, statuses: statuses? })
}

/// Коды, которые значат, что сервер не смог ответить.
fn decode_errors(d: &mut Diags, node: &Node) -> Option<Vec<u16>> {
    let Kind::Seq(items) = &node.kind else {
        d.err(node.pos, LIST_MSG, None);
        return None;
    };
    let mut statuses = Vec::new();
    for item in items {
        let text = text(d, item)?;
        match text.parse::<u16>() {
            Ok(status @ (403 | 404 | 429 | 500..=599)) => statuses.push(status),
            _ => {
                d.err(item.pos, format!("statuses: \"{text}\" не ошибка сервера"), Some("можно: 403, 404, 429 и 500-599".into()));
                return None;
            }
        }
    }
    Some(statuses)
}

/// `coalesce: true` или `{ wait: 5s }`.
fn decode_coalesce(d: &mut Diags, node: &Node) -> Option<Option<Duration>> {
    if !matches!(node.kind, Kind::Map(_)) {
        return bool_value(d, node).map(|on| on.then_some(COALESCE_WAIT));
    }
    let entries = fields(d, node, &["wait"])?;
    let Some(e) = get(entries, "wait") else { return Some(Some(COALESCE_WAIT)) };
    typed(d, &e.value, value::parse_duration).map(Some)
}

/// Объект крупнее половины кеша вытеснял бы из него всё остальное.
fn within_half(d: &mut Diags, pos: Pos, max: Option<ByteSize>, size: ByteSize, default: impl Fn() -> ByteSize) -> Option<ByteSize> {
    match max {
        Some(m) if m.0 > size.0 / 2 => {
            d.err(pos, "max_object не может быть больше половины size", None);
            None
        }
        Some(m) => Some(m),
        None => Some(default()),
    }
}

/// `disk: { path, size, max_object, min_free }`.
fn decode_disk(d: &mut Diags, node: &Node) -> Option<CacheDisk> {
    let entries = fields(d, node, DISK_KEYS)?;
    let path = required(d, entries, node.pos, "path").and_then(|n| directory(d, n));
    let size = required(d, entries, node.pos, "size").and_then(|n| typed(d, n, value::parse_size));
    let mut optional = |key| match get(entries, key) {
        Some(e) => typed(d, &e.value, value::parse_size).map(Some),
        None => Some(None),
    };
    let (max_object, min_free) = (optional("max_object"), optional("min_free"));
    let size = size?;
    let max_object = within_half(d, node.pos, max_object?, size, || ByteSize((size.0 / 10).clamp(1, GIB)))?;
    Some(CacheDisk { path: path?, size, max_object, min_free: min_free?.unwrap_or(ByteSize(GIB)) })
}

fn directory(d: &mut Diags, node: &Node) -> Option<PathBuf> {
    let t = text(d, node)?;
    let why = if t.chars().any(char::is_control) {
        "в path не может быть управляющих символов"
    } else if PathBuf::from(t).file_name().is_none() {
        "path: ожидался каталог только для кеша, например /var/cache/uniproxy"
    } else {
        return Some(PathBuf::from(t));
    };
    d.err(node.pos, why, None);
    None
}

/// Значение ключа, если это блок с ним. Об ошибках сказано при разборе.
fn below<'n>(node: &'n Node, key: &str) -> Option<&'n Node> {
    let Kind::Map(entries) = &node.kind else { return None };
    get(entries, key).map(|e| &e.value)
}

/// Путь без `.` и `..`.
fn plain(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir => _ = out.pop(),
            Component::CurDir => {}
            part => out.push(part),
        }
    }
    out
}

/// Лежит ли каталог там, где кеш в `cache` держит свои файлы: в `00`…`ff`. Рядом с ними он не мешает.
fn is_part_of(dir: &Path, cache: &Path) -> bool {
    let first = dir.strip_prefix(cache).ok().and_then(|rest| rest.components().next());
    first.is_some_and(|name| {
        let name = name.as_os_str().as_encoded_bytes();
        name.len() == 2 && name.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// У каждого сайта свой каталог: иначе каждый считал бы место за двоих и удалял чужое.
pub(super) fn check_disks(d: &mut Diags, sites: Option<&Node>) {
    let Some(Node { kind: Kind::Map(sites), .. }) = sites else { return };
    // Относительный путь идёт от каталога конфига.
    let base = std::path::absolute(d.file()).ok().and_then(|file| file.parent().map(Path::to_path_buf)).unwrap_or_default();
    let mut seen: Vec<(PathBuf, String)> = Vec::new();
    for site in sites {
        let Some(node) = below(&site.value, "cache").and_then(|n| below(n, "disk")).and_then(|n| below(n, "path")) else { continue };
        let Kind::Scalar { text, .. } = &node.kind else { continue };
        let path = plain(&base.join(text));
        match seen.iter().find(|(other, _)| *other == path || is_part_of(&path, other) || is_part_of(other, &path)) {
            Some((other, host)) => d.err(node.pos, format!("каталог {} уже занят кешем сайта {host}", other.display()), Some("укажите каждому сайту свой каталог".into())),
            None => seen.push((path, site.key.clone())),
        }
    }
}
