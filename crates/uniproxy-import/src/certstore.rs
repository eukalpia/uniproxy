//! `crt-store` (configuration.txt 12.7) and the global `crt-base`: the certificate files that a
//! `crt "@NAME/REF"` reference names, and the directory that relative `crt` paths start from.
//!
//! A `load crt FILE` line becomes a file of `tls.certs`. Its key is the file's `FILE.key` (the
//! convention of UniProxy), so `key` is kept only when it is exactly that. The other load options
//! (`ocsp`, `acme`, `domains`, ...) are errors, as are `key-base` and a `key` elsewhere.

use std::collections::HashMap;

use crate::interp::{CertSource, Ctx, GlobalOpts, Proxy};
use crate::bases::{self, join};
use crate::lexer::Word;
use crate::sections::{Directive, Kind, Section};

/// The entries of one store. The unnamed store is the one that `crt "@/REF"` names.
#[derive(Debug, Clone, Default)]
pub struct Store {
    /// `crt-base` of the store; it replaces the global one for its entries.
    pub crt_base: Option<String>,
    /// `key-base` of the store; it replaces the global one for its keys.
    pub key_base: Option<String>,
    /// Files with their aliases; a reference is by alias or by file name.
    pub entries: Vec<Entry>,
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub file: String,
    pub alias: Option<String>,
    /// The key, when it is not `<file>.key`.
    pub key: Option<String>,
}

/// All stores of the configuration, by name ("" for the unnamed one).
pub type Stores = HashMap<String, Store>;

/// The `crt-base` of the global section: a directory that relative `crt` paths start from.
pub fn global_crt_base(d: &Directive, cx: &mut Ctx<'_>, globals: &mut GlobalOpts) {
    let [_, dir] = d.words.as_slice() else {
        cx.diags.error(d.line, "crt-base: нужен один путь к каталогу");
        return;
    };
    if globals.crt_base.is_some() {
        cx.diags.error(d.line, "crt-base задан дважды");
        return;
    }
    if !dir.text.starts_with('/') {
        cx.diags.warn(
            d.line,
            "crt-base с относительным путём: UniProxy считает его от каталога конфига, HAProxy — от текущего каталога",
        );
    }
    globals.crt_base = Some((dir.text.clone(), d.line));
}

/// Builds the stores from the `crt-store` sections. A store name is given once.
pub fn build(sections: &[Section], cx: &mut Ctx<'_>, key_base: Option<&str>) -> Stores {
    let mut stores: Stores = HashMap::new();
    for s in sections.iter().filter(|s| s.kind == Kind::CrtStore) {
        let name = s.name.clone().unwrap_or_default();
        if stores.contains_key(&name) {
            // A second block of the same name adds to the first one's entries.
            cx.diags.warn(s.line, format!("crt-store \"{name}\" задан несколькими секциями: записи складываются"));
        }
        let store = stores.entry(name).or_default();
        for d in &s.body {
            store_line(store, d, cx, key_base);
        }
    }
    stores
}

fn store_line(store: &mut Store, d: &Directive, cx: &mut Ctx<'_>, global_key_base: Option<&str>) {
    let Some(first) = d.words.first() else { return };
    match first.text.as_str() {
        "crt-base" => match d.words.as_slice() {
            [_, dir] => {
                if store.crt_base.is_some() {
                    cx.diags.error(d.line, "crt-base задан дважды в crt-store");
                } else {
                    store.crt_base = Some(dir.text.clone());
                }
            }
            _ => cx.diags.error(d.line, "crt-base: нужен один путь к каталогу"),
        },
        "key-base" => match d.words.as_slice() {
            [_, dir] => {
                if store.key_base.is_some() {
                    cx.diags.error(d.line, "key-base задан дважды в crt-store");
                } else {
                    store.key_base = Some(dir.text.clone());
                }
            }
            _ => cx.diags.error(d.line, "key-base: нужен один путь к каталогу"),
        },
        "load" => {
            let key_base = store.key_base.as_deref().or(global_key_base);
            if let Some(entry) = load(d, cx, key_base) {
                if let Some(alias) = &entry.alias
                    && store.entries.iter().any(|e| e.alias.as_ref() == Some(alias))
                {
                    cx.diags.error(d.line, format!("alias \"{alias}\" уже занят в этом crt-store"));
                    return;
                }
                store.entries.push(entry);
            }
        }
        other => cx.diags.error(d.line, format!("crt-store: директива \"{other}\" не поддерживается")),
    }
}

/// `load crt FILE [key FILE] [alias NAME]`. Other options are errors.
fn load(d: &Directive, cx: &mut Ctx<'_>, key_base: Option<&str>) -> Option<Entry> {
    let mut words = d.words[1..].iter();
    let Some(kind) = words.next() else {
        cx.diags.error(d.line, "load: нужен crt FILE");
        return None;
    };
    if !kind.is("crt") {
        cx.diags.error(d.line, format!("load {}: переносится только load crt FILE", kind.text));
        return None;
    }
    let Some(file) = words.next() else {
        cx.diags.error(d.line, "load crt: нужен путь к файлу");
        return None;
    };
    let mut entry = Entry { file: file.text.clone(), alias: None, key: None };
    let mut key: Option<&Word> = None;
    while let Some(opt) = words.next() {
        let Some(value) = words.next() else {
            cx.diags.error(d.line, format!("load: параметр \"{}\" без значения", opt.text));
            return None;
        };
        match opt.text.as_str() {
            "key" => key = Some(value),
            "alias" => entry.alias = Some(value.text.clone()),
            other => {
                cx.diags.error(d.line, format!("load: параметр \"{other}\" не переносится: {}", unsupported_load_reason(other)));
                return None;
            }
        }
    }
    // `key-base` gives the directory of a relative key. The convention `<file>.key` needs no pair.
    if let Some(key) = key {
        let path = join(key_base, &key.text);
        if path != format!("{}.key", file.text) {
            entry.key = Some(path);
        }
    }
    Some(entry)
}

/// Why a load option of `crt-store` is not carried over. The certificates of a site come from its
/// names and its files; UniProxy makes no certificate of its own at load, no ACME per certificate,
/// and no OCSP or SCT.
fn unsupported_load_reason(option: &str) -> &'static str {
    match option {
        "domains" | "ips" => "имена ACME-сертификата задаёт ACME по сайту (tls: auto), а не строка load; такой сертификат не выпускается",
        "generate-dummy" | "keytype" | "bits" | "curves" => "UniProxy не создаёт самоподписанный сертификат при загрузке",
        "acme" => "ACME по сертификату не делается; глобальный ACME — в секции tls",
        "ocsp" | "ocsp-update" | "issuer" => "OCSP не делается",
        "sctl" => "SCT не делается",
        "jwt" => "JWT-сертификаты не делаются",
        _ => "такой параметр не поддерживается",
    }
}

/// `ssl-load-extra-files <none|all|bundle|sctl|ocsp|issuer|key>*`. UniProxy always reads a key
/// beside a certificate (`<file>.key`) and bundles directories by their names. `<file>.ocsp` is read
/// beside each certificate and stapled, as `all` does in HAProxy; `.issuer` is read by HAProxy only
/// to answer OCSP checks, which UniProxy does not make. `.sctl` is not read.
pub fn extra_files(d: &Directive, cx: &mut Ctx<'_>) {
    if d.words.len() < 2 {
        cx.diags.error(d.line, "ssl-load-extra-files: нужен хотя бы один вариант");
        return;
    }
    for w in &d.words[1..] {
        match w.text.as_str() {
            "all" | "bundle" | "key" | "issuer" | "ocsp" => {}
            "none" => cx.diags.warn(d.line, "ssl-load-extra-files none: UniProxy всегда ищет ключ рядом с сертификатом, как all"),
            "sctl" => cx.diags.warn(d.line, "ssl-load-extra-files sctl: SCT не делается, такие файлы не читаются"),
            other => cx.diags.error(d.line, format!("ssl-load-extra-files: вариант \"{other}\" неизвестен")),
        }
    }
}

/// Rewrites the `crt` of the binds and servers: `@NAME/REF` becomes the file of the entry, and a
/// relative path gets the `crt-base` (the store's own, else the global one).
pub fn apply(proxies: &mut [Proxy], stores: &Stores, globals: &GlobalOpts, cx: &mut Ctx<'_>) {
    let global = bases::of(globals).crt;
    let mut resolve = |path: &str, line| resolve(stores, global.as_deref(), path, line, cx);
    for p in proxies.iter_mut() {
        for b in p.binds.iter_mut() {
            for source in b.certs.iter_mut() {
                // A crt-list is opened as it is named (HAProxy does not join it to crt-base); its lines
                // are checked at import.
                if matches!(source, CertSource::CrtList(_)) {
                    continue;
                }
                match resolve(source_path(source), b.line) {
                    Some((cert, Some(key))) => {
                        *source = CertSource::Pair { cert, key, default: matches!(source, CertSource::Default(_)) };
                    }
                    Some((cert, None)) => set_path(source, cert),
                    None => {}
                }
            }
        }
        for s in p.servers.iter_mut() {
            let tls = &mut s.params.tls;
            if let Some((cert, key)) = tls.cert.as_deref().and_then(|path| resolve(path, s.line)) {
                (tls.cert, tls.key) = (Some(cert), key);
            }
        }
    }
}

/// The file that `crt PATH` means, and that of its key where it is another one.
fn resolve(stores: &Stores, global: Option<&str>, path: &str, line: usize, cx: &mut Ctx<'_>) -> Option<(String, Option<String>)> {
    let Some(reference) = path.strip_prefix('@') else { return Some((join(global, path), None)) };
    let Some((store, entry)) = lookup(stores, reference) else {
        cx.diags.error(line, format!("сертификат \"@{reference}\" не найден в crt-store"));
        return None;
    };
    Some((join(store.crt_base.as_deref(), &entry.file), entry.key.clone()))
}

fn source_path(s: &CertSource) -> &str {
    match s {
        CertSource::File(p) | CertSource::Dir(p) | CertSource::CrtList(p) | CertSource::Default(p) => p,
        CertSource::Pair { cert, .. } => cert,
    }
}

fn set_path(s: &mut CertSource, path: String) {
    match s {
        CertSource::File(p) | CertSource::Dir(p) | CertSource::CrtList(p) | CertSource::Default(p) => *p = path,
        CertSource::Pair { cert, .. } => *cert = path,
    }
}

/// `NAME/REF` (a store and a reference in it) or `/REF` (the unnamed store).
fn lookup<'a>(stores: &'a Stores, reference: &str) -> Option<(&'a Store, &'a Entry)> {
    let (name, rest) = reference.split_once('/')?;
    let store = stores.get(name)?;
    let entry = store.entries.iter().find(|e| e.alias.as_deref() == Some(rest) || e.file == rest)?;
    Some((store, entry))
}

