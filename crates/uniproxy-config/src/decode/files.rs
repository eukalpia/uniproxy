//! `files`: a route, or a site in short form, that serves files from a directory.

use std::path::PathBuf;

use crate::error::Diags;
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};

use super::timeouts::{decode_http_timeouts, default_timeouts};
use super::util::{bool_value, fields, get, has_ctl, plain, required, text};

const FILES_KEYS: &[&str] = &["root", "index", "fallback", "strip", "precompressed", "hidden", "listing", "symlinks", "random_index"];

/// Keys that only servers use. A route or site with `files` and without `to` may not have them.
/// `headers` changes the request to a server; `alerts` mails about servers.
pub(crate) const NEEDS_SERVERS: &[&str] = &[
    "balance", "hash", "health", "backend_tls", "server_socket", "cookie", "retries", "retry_on", "redispatch", "persist", "use_server", "force_persist", "ignore_persist", "be_unpublished", "force_be_switch", "stick", "allbackups", "abort_on_close", "prefer_last_server", "fullconn", "pool_max_conn", "pool_purge_delay", "max_keep_alive_queue", "checkcache", "headers", "fastcgi", "uwsgi", "scgi", "alerts", "server_state", "mirror",
];

/// The `timeouts` keys that apply to a file-only route: the client's, and the tarpit of rules.
const FILE_TIMEOUT_KEYS: &[&str] = &["client", "tarpit"];

/// `files: /srv/www` (the root with every default), or a block with `root` and the other keys.
/// `None` only when an error has been reported.
pub(super) fn decode_files(d: &mut Diags, node: &Node) -> Option<Files> {
    match &node.kind {
        Kind::Scalar { .. } => root_path(d, node).map(Files::new),
        Kind::Seq(_) => {
            d.err(node.pos, "files: ожидалась строка с путём или блок с root", None);
            None
        }
        _ => decode_block(d, node),
    }
}

/// A route of `files` alone: no servers, so what is not on the disk is not found. Its `timeouts`
/// may set only the keys that the file layer uses; the others would do nothing.
pub(super) fn file_only(d: &mut Diags, entries: &[Entry], files: Files) -> Option<Action> {
    let timeouts = match get(entries, "timeouts") {
        Some(e) => {
            if let Kind::Map(keys) = &e.value.kind {
                for key in keys.iter().filter(|k| !FILE_TIMEOUT_KEYS.contains(&k.key.as_str())) {
                    d.err(key.key_pos, format!("ключ \"{}\" имеет смысл только вместе с to", key.key), None);
                }
            }
            decode_http_timeouts(d, &e.value)
        }
        None => Some(default_timeouts()),
    };
    Some(Action::Proxy(Proxy {
        timeouts: timeouts?,
        files: Some(files),
        health: HealthCheck { enabled: false, ..HealthCheck::default() },
        ..Proxy::new(Vec::new())
    }))
}

/// The checks that tie `files` to the rest of its route (or site). `has_to`: the route has servers
/// of its own. `prefix`: its path begins with something that `strip` can take off.
pub(super) fn check_context(d: &mut Diags, entries: &[Entry], files: &Node, has_to: bool, prefix: bool) {
    if !has_to {
        for key in NEEDS_SERVERS {
            if let Some(e) = get(entries, key) {
                d.err(e.key_pos, format!("ключ \"{key}\" имеет смысл только вместе с to"), None);
            }
        }
    }
    let Kind::Map(keys) = &files.kind else { return };
    if let Some(e) = get(keys, "fallback")
        && (has_to || get(entries, "fastcgi").is_some())
        && !texts(&e.value).all(|t| t.contains(Fallback::PATH))
    {
        d.err(e.key_pos, "fallback нужен только без to: то, чего нет на диске, получают серверы", None);
    }
    if let Some(e) = get(keys, "strip")
        && !prefix
        && matches!(&e.value.kind, Kind::Scalar { text, quoted: false } if text == "true")
    {
        d.err(e.key_pos, "strip: отрезать нечего: нужен маршрут с префиксом, например path: /assets/*", None);
    }
}

fn root_path(d: &mut Diags, node: &Node) -> Option<PathBuf> {
    let t = text(d, node)?;
    if t.is_empty() {
        d.err(node.pos, "корень files не может быть пустым", None);
        return None;
    }
    if t.contains('\0') {
        d.err(node.pos, "корень files содержит NUL", None);
        return None;
    }
    if t.chars().any(char::is_control) {
        d.err(node.pos, "в корне files не может быть управляющих символов", None);
        return None;
    }
    Some(PathBuf::from(t))
}

/// The texts of a scalar or of a list of them.
fn texts(node: &Node) -> impl Iterator<Item = &str> {
    let items = if let Kind::Seq(items) = &node.kind { items.as_slice() } else { std::slice::from_ref(node) };
    items.iter().filter_map(|n| if let Kind::Scalar { text, .. } = &n.kind { Some(text.as_str()) } else { None })
}

fn decode_block(d: &mut Diags, node: &Node) -> Option<Files> {
    let entries = fields(d, node, FILES_KEYS)?;
    let defaults = Files::new(PathBuf::new());
    let root = match required(d, entries, node.pos, "root") {
        Some(n) => root_path(d, n),
        None => None,
    };
    let random_index = flag(d, entries, "random_index");
    let index = match get(entries, "index") {
        Some(e) if random_index == Some(true) => {
            d.err(e.key_pos, "index и random_index нельзя использовать вместе", None);
            None
        }
        None if random_index == Some(true) => Some(Vec::new()),
        Some(e) => decode_index(d, &e.value),
        None => Some(defaults.index),
    };
    let fallback = match get(entries, "fallback") {
        Some(e) => decode_fallbacks(d, &e.value),
        None => Some(Vec::new()),
    };
    let strip = flag(d, entries, "strip");
    let precompressed = match get(entries, "precompressed") {
        Some(e) => decode_precompressed(d, &e.value),
        None => Some(defaults.precompressed),
    };
    let hidden = flag(d, entries, "hidden");
    let listing = flag(d, entries, "listing");
    let symlinks = match get(entries, "symlinks") {
        Some(e) => decode_symlinks(d, &e.value),
        None => Some(defaults.symlinks),
    };
    Some(Files {
        root: root?,
        index: index?,
        fallback: fallback?,
        strip: strip?,
        precompressed: precompressed?,
        hidden: hidden?,
        listing: listing?,
        symlinks: symlinks?,
        random_index: random_index?,
    })
}

fn flag(d: &mut Diags, entries: &[Entry], key: &str) -> Option<bool> {
    match get(entries, key) {
        Some(e) => bool_value(d, &e.value),
        None => Some(false),
    }
}

/// Why `name` is not a plain file name, if it is not.
fn name_problem(name: &str) -> Option<&'static str> {
    if name.is_empty() {
        Some("пустое имя")
    } else if name == "." || name == ".." {
        Some("«.» и «..» не имена файлов")
    } else if name.contains('/') {
        Some("содержит «/»")
    } else if has_ctl(name) {
        Some("управляющие символы")
    } else {
        None
    }
}

/// `index`: one name, or a list of names in the order they are tried. `[]`: no index.
fn decode_index(d: &mut Diags, node: &Node) -> Option<Vec<String>> {
    let items: Vec<&Node> = match &node.kind {
        Kind::Seq(items) => items.iter().collect(),
        _ => vec![node],
    };
    let mut out = Vec::new();
    let mut ok = true;
    for item in items {
        let Some(name) = text(d, item) else {
            ok = false;
            continue;
        };
        match name_problem(name) {
            Some(why) => {
                d.err(item.pos, format!("index: {why}: \"{name}\""), None);
                ok = false;
            }
            None => out.push(name.to_string()),
        }
    }
    ok.then_some(out)
}

/// `fallback`: a file, or a list of files that are tried in this order and maybe a status at its end.
fn decode_fallbacks(d: &mut Diags, node: &Node) -> Option<Vec<Fallback>> {
    let Kind::Seq(items) = &node.kind else { return decode_fallback(d, node).map(|one| vec![one]) };
    if items.is_empty() || items.len() > 10 {
        d.err(node.pos, "fallback: от 1 до 10 файлов", None);
        return None;
    }
    let all: Vec<Option<Fallback>> = items.iter().map(|item| decode_fallback(d, item)).collect();
    let all: Vec<Fallback> = all.into_iter().collect::<Option<_>>()?;
    if let Some(at) = all.iter().position(|f| matches!(f, Fallback::Status(_))).filter(|at| at + 1 < all.len()) {
        d.err(items[at + 1].pos, "fallback: после кода ответа ничего не пробуется", None);
        return None;
    }
    Some(all)
}

fn decode_fallback(d: &mut Diags, node: &Node) -> Option<Fallback> {
    let path = text(d, node)?;
    if let Some(code) = path.strip_prefix('=') {
        let known = code.parse().ok().filter(|code| (400..600).contains(code) && ERROR_CODES.contains(code));
        if known.is_none() {
            d.err(node.pos, format!("fallback: \"{path}\""), Some("код страницы ошибки от 400, например =404".into()));
        }
        return known.map(Fallback::Status);
    }
    let rel = path.strip_prefix('/').unwrap_or(path);
    // (What a path stands for has been checked when it comes.)
    let example = rel.replace(Fallback::PATH, "x");
    if let Some(why) = example.split('/').find_map(name_problem) {
        d.err(node.pos, format!("fallback: {why} в пути \"{path}\""), None);
        return None;
    }
    if crate::model::is_program_source(example.as_bytes()) {
        d.err(node.pos, format!("fallback: \"{path}\" — исходный текст программы, такие файлы не отдаются"), None);
        return None;
    }
    Some(Fallback::File(rel.to_string()))
}

/// `precompressed`: `true` (br, zstd, gzip), `false` or `off` (none), or a list in order of preference.
fn decode_precompressed(d: &mut Diags, node: &Node) -> Option<Vec<Precompressed>> {
    if let Kind::Seq(items) = &node.kind {
        if items.is_empty() {
            d.err(node.pos, "список precompressed пуст: чтобы выключить, пишите false", None);
            return None;
        }
        let mut out: Vec<Precompressed> = Vec::new();
        let mut ok = true;
        for item in items {
            let Some(t) = text(d, item) else {
                ok = false;
                continue;
            };
            let kind = match t {
                "br" => Precompressed::Br,
                "zstd" => Precompressed::Zstd,
                "gzip" => Precompressed::Gzip,
                _ => {
                    d.err(item.pos, format!("precompressed: неизвестный вид \"{t}\""), Some("допустимо: br, zstd, gzip".into()));
                    ok = false;
                    continue;
                }
            };
            if out.contains(&kind) {
                d.err(item.pos, format!("precompressed: \"{t}\" повторяется"), None);
                ok = false;
            } else {
                out.push(kind);
            }
        }
        return ok.then_some(out);
    }
    match plain(d, node, "ожидалось true, false, off или список")? {
        "true" => Some(vec![Precompressed::Br, Precompressed::Zstd, Precompressed::Gzip]),
        "false" | "off" => Some(Vec::new()),
        _ => {
            d.err(node.pos, "precompressed: ожидалось true, false, off или список", Some("список из br, zstd, gzip".into()));
            None
        }
    }
}

fn decode_symlinks(d: &mut Diags, node: &Node) -> Option<Symlinks> {
    let t = text(d, node)?;
    match t {
        "inside" => Some(Symlinks::Inside),
        "none" => Some(Symlinks::None),
        "any" => Some(Symlinks::Any),
        _ => {
            d.err(node.pos, format!("symlinks: неизвестное значение \"{t}\""), Some("допустимо: inside, none, any".into()));
            None
        }
    }
}
