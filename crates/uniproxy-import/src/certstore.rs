//! `crt-store` (configuration.txt 12.7) and the global `crt-base`: the certificate files that a
//! `crt "@NAME/REF"` reference names, and the directory that relative `crt` paths start from.
//!
//! A `load crt FILE` line becomes a file of `tls.certs`, or a `{cert, key}` pair when its key is
//! elsewhere than `FILE.key`. `ocsp`, `issuer` and `ocsp-update` become `tls.cert_options`; `acme`
//! with its options becomes `tls.crt_store`. What UniProxy cannot do is an error.

use std::collections::HashMap;
use std::path::PathBuf;

use uniproxy_config::model::CertOptions;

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
    /// The line of the `load`.
    pub line: usize,
    /// `acme NAME ...`: the certificate is issued by that section, for these names.
    pub acme: Option<AcmeLoad>,
    /// `ocsp` and `issuer`, as written, and `ocsp-update on`.
    pub ocsp: Option<String>,
    pub issuer: Option<String>,
    pub ocsp_update: bool,
    /// `jwt on`.
    pub jwt: bool,
}

/// The options of a `load` line that make it an ACME certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeLoad {
    pub section: String,
    /// `domains`, lower case, in order: the first is the CN.
    pub domains: Vec<String>,
    /// `ips`, in order.
    pub ips: Vec<std::net::IpAddr>,
    /// `generate-dummy on`: the temporary certificate is made with `keytype` and `curves` at once.
    pub generate_dummy: bool,
    /// `curves` as UniProxy names them (`P-256` or `P-384`), with `generate-dummy` only.
    pub curves: Option<&'static str>,
}

/// A `tls.crt_store` entry the importer makes from a `load ... acme` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrtStoreOut {
    pub alias: Option<String>,
    pub section: String,
    pub domains: Vec<String>,
    pub ips: Vec<std::net::IpAddr>,
    pub generate_dummy: bool,
    pub curves: Option<&'static str>,
    pub line: usize,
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

/// `load crt FILE [key FILE] [alias NAME]`, and with `acme NAME domains ...` an ACME certificate.
/// Other options are errors.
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
    let mut entry = Entry { file: file.text.clone(), alias: None, key: None, line: d.line, acme: None, ocsp: None, issuer: None, ocsp_update: false, jwt: false };
    let mut key: Option<&Word> = None;
    let (mut acme_section, mut domains, mut generate_dummy, mut keytype, mut curves) = (None::<String>, Vec::<String>::new(), None::<bool>, false, None::<&'static str>);
    let mut curves_text: Option<&Word> = None;
    let mut ips = Vec::new();
    while let Some(opt) = words.next() {
        let Some(value) = words.next() else {
            cx.diags.error(d.line, format!("load: параметр \"{}\" без значения", opt.text));
            return None;
        };
        match opt.text.as_str() {
            "key" => key = Some(value),
            "alias" => entry.alias = Some(value.text.clone()),
            "acme" => acme_section = Some(value.text.clone()),
            "ocsp" => entry.ocsp = Some(value.text.clone()),
            "issuer" => entry.issuer = Some(value.text.clone()),
            "ocsp-update" | "jwt" => {
                let on = match value.text.as_str() {
                    "on" => true,
                    "off" => false,
                    other => {
                        cx.diags.error(d.line, format!("{} {other}: нужно on или off", opt.text));
                        return None;
                    }
                };
                if opt.is("ocsp-update") {
                    entry.ocsp_update = on;
                } else {
                    entry.jwt = on;
                }
            }
            "domains" => domains = value.text.split(',').map(|d| d.trim().to_ascii_lowercase()).filter(|d| !d.is_empty()).collect(),
            "ips" => {
                for text in value.text.split(',').map(str::trim).filter(|t| !t.is_empty()) {
                    let Ok(ip) = text.parse() else {
                        cx.diags.error(d.line, format!("ips \"{text}\": не IP-адрес"));
                        return None;
                    };
                    ips.push(ip);
                }
            }
            "generate-dummy" => match value.text.as_str() {
                "on" => generate_dummy = Some(true),
                "off" => generate_dummy = Some(false),
                other => {
                    cx.diags.error(d.line, format!("generate-dummy {other}: нужно on или off"));
                    return None;
                }
            },
            "keytype" => match value.text.as_str() {
                "ECDSA" => keytype = true,
                "RSA" => {
                    cx.diags.error(d.line, "keytype RSA не переносится: ключи RSA UniProxy не создаёт (его библиотека ring этого не умеет)");
                    return None;
                }
                other => {
                    cx.diags.error(d.line, format!("keytype {other}: нужен RSA или ECDSA"));
                    return None;
                }
            },
            "curves" => curves_text = Some(value),
            other => {
                cx.diags.error(d.line, format!("load: параметр \"{other}\" не переносится: {}", unsupported_load_reason(other)));
                return None;
            }
        }
    }
    if let Some(value) = curves_text {
        curves = match value.text.as_str() {
            "P-256" | "prime256v1" | "secp256r1" => Some("P-256"),
            "P-384" | "secp384r1" => Some("P-384"),
            other => {
                cx.diags.error(d.line, format!("curves {other} не переносится: UniProxy выпускает ECDSA P-256 или P-384"));
                return None;
            }
        };
    }
    // `key-base` gives the directory of a relative key. Whether it matches UniProxy's implicit key
    // path is checked later in `resolve`, once `crt-base` and `ssl-load-extra-del-ext` are known.
    if let Some(key) = key {
        entry.key = Some(join(key_base, &key.text));
    }
    if let Some(section) = acme_section {
        if !valid_section(&section) {
            cx.diags.error(d.line, format!("acme \"{section}\": неверное имя секции"));
            return None;
        }
        if domains.is_empty() && ips.is_empty() {
            cx.diags.error(d.line, "load acme: нужен domains или ips: UniProxy выдаёт сертификат на имена и адреса оттуда");
            return None;
        }
        if !generate_dummy.unwrap_or(false) && (keytype || curves.is_some()) {
            cx.diags.error(d.line, "load: keytype и curves нужны с generate-dummy on");
            return None;
        }
        if entry.jwt {
            cx.diags.error(d.line, "load: jwt on вместе с acme не переносится: сертификат ACME появляется после старта, а ключи для jwt_verify_cert читаются при старте");
            return None;
        }
        cx.diags.warn(d.line, "файл записи acme не переносится: UniProxy выпускает сертификат сам и пишет его в свой каталог");
        entry.acme = Some(AcmeLoad { section, domains, ips, generate_dummy: generate_dummy.unwrap_or(false), curves });
    } else if !domains.is_empty() || !ips.is_empty() || generate_dummy == Some(true) || keytype || curves.is_some() {
        cx.diags.error(d.line, "load: domains, ips, generate-dummy, keytype и curves переносятся только с acme NAME");
        return None;
    }
    Some(entry)
}

/// A section name the configuration takes: a plain word.
pub(crate) fn valid_section(name: &str) -> bool {
    name.len() <= 32 && name.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Why a load option of `crt-store` is not carried over.
fn unsupported_load_reason(option: &str) -> &'static str {
    match option {
        "bits" => "ключи RSA UniProxy не создаёт: его библиотека (ring) этого не умеет",
        "sctl" => "TLS-библиотека не умеет отдавать метки SCT расширением (метки внутри самого сертификата работают)",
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
    let key_del_ext = globals.key_del_ext;
    let mut resolve = |path: &str, line| resolve(stores, global.as_deref(), key_del_ext, path, line, cx);
    for p in proxies.iter_mut() {
        for b in p.binds.iter_mut() {
            for source in b.certs.iter_mut() {
                // A crt-list is opened as it is named (HAProxy does not join it to crt-base); its lines
                // are checked at import.
                if matches!(source, CertSource::CrtList(_) | CertSource::Acme(_)) {
                    continue;
                }
                // An entry that ACME issues: the frontend's sites take its section (`tls_of`).
                if let Some(section) = acme_of(stores, source_path(source)) {
                    *source = CertSource::Acme(section);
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

/// The file that `crt PATH` means, and that of its key where it differs from UniProxy's implicit
/// key convention (`<crt>.key`, or with the last extension stripped under `ssl-load-extra-del-ext`).
pub(crate) fn resolve(
    stores: &Stores,
    global: Option<&str>,
    key_del_ext: bool,
    path: &str,
    line: usize,
    cx: &mut Ctx<'_>,
) -> Option<(String, Option<String>)> {
    let Some(reference) = path.strip_prefix('@') else { return Some((join(global, path), None)) };
    let Some((store, entry)) = lookup(stores, reference) else {
        cx.diags.error(line, format!("сертификат \"@{reference}\" не найден в crt-store"));
        return None;
    };
    if entry.acme.is_some() {
        cx.diags.error(line, format!("сертификат \"@{reference}\" выдаёт ACME: bind его не получает; назовите секцию в tls: {{acme: NAME}} сайта (не переносится пока)"));
        return None;
    }
    let crt_path = join(store.crt_base.as_deref().or(global), &entry.file);
    let implicit = implicit_key_path(&crt_path, key_del_ext);
    let key = entry.key.clone().filter(|k| *k != implicit);
    Some((crt_path, key))
}

fn implicit_key_path(crt_path: &str, key_del_ext: bool) -> String {
    if key_del_ext {
        let name_start = crt_path.rfind('/').map_or(0, |i| i + 1);
        if let Some(dot) = crt_path[name_start..].rfind('.') {
            return format!("{}.key", &crt_path[..name_start + dot]);
        }
    }
    format!("{crt_path}.key")
}

/// The section of an ACME entry that `crt PATH` names, if it names one.
fn acme_of(stores: &Stores, path: &str) -> Option<String> {
    let (_, entry) = lookup(stores, path.strip_prefix('@')?)?;
    entry.acme.as_ref().map(|a| a.section.clone())
}

fn source_path(s: &CertSource) -> &str {
    match s {
        CertSource::File(p) | CertSource::Dir(p) | CertSource::CrtList(p) | CertSource::Default(p) => p,
        CertSource::Pair { cert, .. } => cert,
        CertSource::Acme(_) => "",
    }
}

fn set_path(s: &mut CertSource, path: String) {
    match s {
        CertSource::File(p) | CertSource::Dir(p) | CertSource::CrtList(p) | CertSource::Default(p) => *p = path,
        CertSource::Pair { cert, .. } => *cert = path,
        CertSource::Acme(_) => {}
    }
}

/// `NAME/REF` (a store and a reference in it) or `/REF` (the unnamed store).
fn lookup<'a>(stores: &'a Stores, reference: &str) -> Option<(&'a Store, &'a Entry)> {
    let (name, rest) = reference.split_once('/')?;
    let store = stores.get(name)?;
    let entry = store.entries.iter().find(|e| e.alias.as_deref() == Some(rest) || e.file == rest)?;
    Some((store, entry))
}


/// The `load ... acme` entries of every store, for `tls.crt_store`, in the order of the file.
pub fn acme_entries(stores: &Stores) -> Vec<CrtStoreOut> {
    let mut names: Vec<&String> = stores.keys().collect();
    names.sort();
    let mut out = Vec::new();
    for name in names {
        for e in &stores[name].entries {
            if let Some(a) = &e.acme {
                out.push(CrtStoreOut { alias: e.alias.clone(), section: a.section.clone(), domains: a.domains.clone(), ips: a.ips.clone(), generate_dummy: a.generate_dummy, curves: a.curves, line: e.line });
            }
        }
    }
    out
}

/// `tls.cert_options`: what the entries of every store say of the OCSP of their certificates, by
/// the path that `tls.certs` and the sites name them with. The first entry of a path wins.
pub fn cert_options(stores: &Stores, globals: &GlobalOpts) -> Vec<CertOptions> {
    let global = bases::of(globals).crt;
    let mut names: Vec<&String> = stores.keys().collect();
    names.sort();
    let mut out: Vec<CertOptions> = Vec::new();
    for name in names {
        let store = &stores[name];
        let base = store.crt_base.as_deref().or(global.as_deref());
        for e in store.entries.iter().filter(|e| e.acme.is_none()) {
            let cert = PathBuf::from(join(base, &e.file));
            // `<cert>.ocsp` is read without being named.
            let beside = format!("{}.ocsp", cert.display());
            let ocsp = e.ocsp.as_deref().map(|p| join(base, p)).filter(|p| *p != beside).map(PathBuf::from);
            let issuer = e.issuer.as_deref().map(|p| PathBuf::from(join(base, p)));
            if (ocsp.is_some() || issuer.is_some() || e.ocsp_update) && !out.iter().any(|o| o.cert == cert) {
                out.push(CertOptions { cert, ocsp, issuer, ocsp_update: e.ocsp_update });
            }
        }
    }
    out
}

/// `tls.jwt_certs`: the entries with `jwt on`, by the names that `jwt_verify_cert` finds them under in HAProxy: `@STORE/ALIAS`,
/// `@STORE/FILE`, and of the unnamed store without an alias the path.
pub fn jwt_certs(stores: &Stores, globals: &GlobalOpts) -> Vec<(String, PathBuf)> {
    let global = bases::of(globals).crt;
    let mut names: Vec<&String> = stores.keys().collect();
    names.sort();
    let mut out: Vec<(String, PathBuf)> = Vec::new();
    for store in names {
        let entries = &stores[store];
        let base = entries.crt_base.as_deref().or(global.as_deref());
        for e in entries.entries.iter().filter(|e| e.jwt) {
            let path = join(base, &e.file);
            let name = match &e.alias {
                Some(alias) => format!("@{store}/{alias}"),
                None if store.is_empty() => path.clone(),
                None => format!("@{store}/{}", e.file.trim_start_matches('/')),
            };
            if !out.iter().any(|(known, _)| *known == name) {
                out.push((name, PathBuf::from(path)));
            }
        }
    }
    out
}
