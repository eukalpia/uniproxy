//! Сайт: сборка из маршрутов, TLS фронтенда, сжатие и кеш.

use super::rules::select_acls;
use super::timeouts::tarpit_of;
use crate::extras::CacheDef;
use crate::interp::{AclDef, CacheRef, CertSource, Ctx, Proxy};
use super::bind_tls;
use super::listen::SniPolicy;
use std::collections::HashMap;
use std::path::PathBuf;
use uniproxy_config::model::{ByteSize, CertRef, Compress, CompressAlgo, HeaderRules, Route, RuleText, Site, SiteCache, TlsMode};

/// Общее для всех сайтов фронтенда: TLS, лимит и правила сайта.
pub(super) struct SiteBase {
    pub(super) tls: TlsMode,
    pub(super) http_request: Vec<RuleText>,
    pub(super) http_response: Vec<RuleText>,
}

pub(super) fn build_site(
    p: &Proxy,
    base: &SiteBase,
    host: &str,
    routes: Vec<Route>,
    used: &[&Proxy],
    caches: &HashMap<String, CacheDef>,
    cx: &mut Ctx<'_>,
) -> Site {

    let texts: Vec<&str> = base.http_request
        .iter()
        .chain(&base.http_response)
        .chain(
            routes
                .iter()
                .flat_map(|r| r.http_request.iter().chain(&r.http_response).chain(&r.http_after_response)),
        )
        .map(|r| r.text.as_str())
        .chain(p.site.after_response.iter().map(|r| r.text.as_str()))
        .chain(used.iter().flat_map(|b| b.site.after_response.iter().map(|r| r.text.as_str())))
        .chain(used.iter().flat_map(|b| persist_conditions(b)))
        .chain(p.persist.force_be_switch.iter().map(|c| c.text.as_str()))
        .collect();
    let mut sources: Vec<&[AclDef]> = vec![&p.acls];
    sources.extend(used.iter().map(|b| b.acls.as_slice()));
    let acls = select_acls(&texts, &sources, cx);
    let compress = site_compress(p, used, cx);
    let cache = site_cache(p, used, caches, cx);
    Site {
        log: None,
        host: host.to_string(),
        tls: base.tls.clone(),
        rate_limit: None,
        routes,
        // HAProxy never redirects HTTP to HTTPS on its own; keep that behaviour.
        http: uniproxy_config::model::HttpMode::Serve,
        response_headers: HeaderRules::default(),
        acls,
        http_request: base.http_request.clone(),
        http_response: base.http_response.clone(),
        http_after_response: Vec::new(),
        tarpit: tarpit_of(p),
        errorfiles: None,
        errors: Vec::new(),
        unique_id: None,
        captures: Default::default(),
        options: Default::default(),
        compress,
        cache,
        client_auth: None,
    }
}

/// Сжатие сайта из `compression` фронтенда и его бэкендов. Сайт сжимает одинаково.
fn site_compress(front: &Proxy, backs: &[&Proxy], cx: &mut Ctx<'_>) -> Option<Compress> {
    let mut found: Vec<(Compress, usize, bool)> = Vec::new();
    let sources: Vec<(&Proxy, bool)> = std::iter::once((front, true))
        .chain(backs.iter().map(|b| (*b, false)))
        .collect();
    for (p, from_front) in &sources {
        if p.compress_algos.is_none() && p.compress_types.is_none() {
            continue;
        }
        let line = p
            .compress_algos
            .as_ref()
            .or(p.compress_types.as_ref())
            .map_or(p.line, |(_, l)| *l);
        let algorithms: Vec<CompressAlgo> = match &p.compress_algos {
            Some((names, _)) => names
                .iter()
                .filter_map(|n| match n.as_str() {
                    "gzip" => Some(CompressAlgo::Gzip),
                    "deflate" => Some(CompressAlgo::Deflate),
                    "br" => Some(CompressAlgo::Brotli),
                    _ => None,
                })
                .collect(),
            None => {
                cx.diags.warn(line, "compression type без algo: сжатие с алгоритмами UniProxy по умолчанию (br, gzip)");
                vec![CompressAlgo::Brotli, CompressAlgo::Gzip]
            }
        };
        if algorithms.is_empty() {
            continue;
        }
        let types = p
            .compress_types
            .as_ref()
            .map(|(t, _)| t.clone())
            .unwrap_or_default();
        found.push((
            Compress {
                algorithms,
                types,
                min_size: ByteSize(1024),
                level: None,
            },
            line,
            *from_front,
        ));
    }
    let (first, _, _) = found.first()?.clone();
    if let Some((_, line, _)) = found.iter().find(|(c, _, _)| *c != first) {
        cx.diags.error(
            *line,
            "сжатие на фронтенде и бэкендах сайта задано по-разному: UniProxy задаёт одно сжатие на сайт",
        );
    }
    if let Some((_, line, _)) = found.iter().find(|(_, _, front)| !front)
        && backs
            .iter()
            .any(|b| b.compress_algos.is_none() && b.compress_types.is_none())
    {
        cx.diags.warn(
            *line,
            "сжатие бэкенда применяется ко всем маршрутам сайта: UniProxy задаёт сжатие на сайт",
        );
    }
    Some(first)
}

/// Кеш сайта из `cache-use` / `cache-store` фронтенда и бэкендов. Одна секция на сайт.
fn site_cache(
    front: &Proxy,
    backs: &[&Proxy],
    caches: &HashMap<String, CacheDef>,
    cx: &mut Ctx<'_>,
) -> Option<SiteCache> {
    let refs: Vec<&CacheRef> = front
        .cache_refs
        .iter()
        .chain(backs.iter().flat_map(|b| b.cache_refs.iter()))
        .collect();
    let first = refs.first()?;
    if let Some(other) = refs.iter().find(|r| r.name != first.name) {
        cx.diags.error(
            other.line,
            format!(
                "на сайте может быть одна секция cache: здесь {} и {}",
                first.name, other.name
            ),
        );
        return None;
    }
    let Some(def) = caches.get(&first.name) else {
        cx.diags.error(
            first.line,
            format!("секция cache \"{}\" не найдена", first.name),
        );
        return None;
    };
    cx.diags.warn(
        first.line,
        "UniProxy кеширует все GET и HEAD сайта, а не выбранные запросы: cache-use / cache-store заменены кешем сайта",
    );
    Some(SiteCache {
        size: ByteSize(def.size),
        max_object: ByteSize(def.max_object),
        max_age: def.max_age,
        vary: def.vary,
    })
}

/// The certificate sources of a frontend's TLS binds, when they are a set (a directory, several
/// certificates, or one beside a crt-list) and not the one PEM file of a site. `None` for a site
/// with its own file, and for a frontend without TLS.
pub(super) fn pool_of(p: &Proxy) -> Option<Vec<CertRef>> {
    let first = p.binds.iter().find(|b| b.ssl)?;
    match super::bind_tls::file_sources(first).as_slice() {
        [] => None,
        [CertSource::File(_) | CertSource::Pair { default: false, .. }] if crt_lists_of(p).is_empty() => None,
        sources => Some(sources.iter().map(|s| s.cert_ref()).collect()),
    }
}

/// The `crt-list` files of a frontend's TLS binds (`tls.crt_lists`).
pub(super) fn crt_lists_of(p: &Proxy) -> Vec<PathBuf> {
    p.binds.iter().find(|b| b.ssl).map(super::bind_tls::crt_list_files).unwrap_or_default()
}

/// The certificate policy of a frontend: that of its TLS binds, which have the same certificates
/// (see [`tls_of`]).
pub(super) fn sni_of(p: &Proxy, cx: &mut Ctx<'_>) -> SniPolicy {
    let Some(first) = p.binds.iter().find(|b| b.ssl) else { return SniPolicy::default() };
    SniPolicy { strict: bind_tls::is_strict(first), default_cert: bind_tls::default_cert(first, cx) }
}

pub(super) fn tls_of(p: &Proxy, cx: &mut Ctx<'_>) -> Option<TlsMode> {
    let ssl: Vec<_> = p.binds.iter().filter(|b| b.ssl).collect();
    let Some(first) = ssl.first() else {
        return Some(TlsMode::Off);
    };
    for b in &ssl {
        if b.certs != first.certs {
            cx.diags.error(
                b.line,
                "у фронтенда разные сертификаты: UniProxy берёт один сертификат на фронтенд",
            );
            return None;
        }
    }
    if let Some(paths) = pool_of(p) {
        cx.diags.warn(
            first.line,
            format!(
                "сертификаты {} берутся из общего набора tls.certs; сайты фронтенда получают tls: auto. Имена, которых нет в наборе, получат сертификат через ACME, как при tls: auto",
                paths.iter().map(|c| match c {
                    CertRef::Path(p) | CertRef::Pair { cert: p, .. } => p.display().to_string(),
                }).collect::<Vec<_>>().join(", ")
            ),
        );
        return Some(TlsMode::Auto);
    }
    // The lines of a crt-list name their own certificates: the sites take them by name, as `auto`.
    if !crt_lists_of(p).is_empty() {
        return Some(TlsMode::Auto);
    }
    if let [CertSource::Pair { cert, key, .. }] = first.certs.as_slice() {
        return Some(TlsMode::Manual { cert: cert.into(), key: key.into() });
    }
    let [CertSource::File(crt)] = first.certs.as_slice() else {
        return None;
    };
    let crt = crt.clone();
    cx.diags.warn(
        first.line,
        format!("сертификат и ключ взяты из одного PEM-файла {crt}: проверьте, что UniProxy принимает такой файл"),
    );
    Some(TlsMode::Manual {
        cert: crt.clone().into(),
        key: crt.into(),
    })
}

/// The conditions of force-persist, ignore-persist, use-server and stick of the backend.
fn persist_conditions(b: &Proxy) -> impl Iterator<Item = &str> {
    b.persist.conditions().chain(b.stick.iter().filter_map(|s| s.cond.as_ref())).map(|c| c.text.as_str())
}
