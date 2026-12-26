//! Блок `cache` сайта.

use std::path::PathBuf;
use std::time::Duration;

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::{Kind, Node};
use crate::value;

use super::util::{bool_value, fields, get, required, text, typed};

const CACHE_KEYS: &[&str] = &["size", "max_object", "max_age", "vary", "disk"];
const DISK_KEYS: &[&str] = &["path", "size", "max_object", "min_free"];

const GIB: u64 = 1 << 30;

/// `cache: { size, max_object, max_age, vary, disk }`.
pub(super) fn decode_cache(d: &mut Diags, node: &Node) -> Option<SiteCache> {
    let entries = fields(d, node, CACHE_KEYS)?;
    let size = required(d, entries, node.pos, "size").and_then(|n| typed(d, n, value::parse_size));
    let max_object = match get(entries, "max_object") {
        Some(e) => typed(d, &e.value, value::parse_size).map(Some),
        None => Some(None),
    };
    let max_age = match get(entries, "max_age") {
        Some(e) => typed(d, &e.value, value::parse_duration),
        None => Some(Duration::from_secs(60)),
    };
    let vary = match get(entries, "vary") {
        Some(e) => bool_value(d, &e.value),
        None => Some(true),
    };
    let disk = match get(entries, "disk") {
        Some(e) => decode_disk(d, &e.value).map(Some),
        None => Some(None),
    };
    let size = size?;
    let max_object = within_half(d, node.pos, max_object?, size, || ByteSize((size.0 / 256).max(1)))?;
    Some(SiteCache { size, max_object, max_age: max_age?, vary: vary?, disk: disk? })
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

/// У каждого сайта свой каталог: иначе каждый считал бы место за двоих и удалял чужое.
pub(super) fn check_disks(d: &mut Diags, sites: Option<&Node>) {
    let Some(Node { kind: Kind::Map(sites), .. }) = sites else { return };
    let mut seen: Vec<(PathBuf, String)> = Vec::new();
    for site in sites {
        let Some(node) = below(&site.value, "cache").and_then(|n| below(n, "disk")).and_then(|n| below(n, "path")) else { continue };
        let Kind::Scalar { text, .. } = &node.kind else { continue };
        let path: PathBuf = PathBuf::from(text).components().collect();
        match seen.iter().find(|(other, _)| *other == path) {
            Some((_, host)) => d.err(node.pos, format!("каталог {} уже занят кешем сайта {host}", path.display()), Some("укажите каждому сайту свой каталог".into())),
            None => seen.push((path, site.key.clone())),
        }
    }
}
