//! Общие помощники тестов: конвертация, проверка YAML через `from_yaml`, поиск диагностик.
#![allow(dead_code)]

use uniproxy_config::from_yaml;
use uniproxy_config::model::{Action, Config, Proxy, Route, Site};
use uniproxy_import::{Conversion, Diagnostic, Severity, convert};

pub fn conv(src: &str) -> Conversion {
    convert(src, "haproxy.cfg", None)
}

/// A route that names another one (`use_route`) is that one, for tests that look at the servers.
fn with_routes_in_place(mut cfg: Config) -> Config {
    let all: Vec<Route> = cfg.sites.iter().flat_map(|s| s.routes.clone()).collect();
    for r in cfg.sites.iter_mut().flat_map(|s| &mut s.routes) {
        let Action::Use(name) = &r.action else { continue };
        if let Some(found) = all.iter().find(|x| x.name.as_ref().is_some_and(|n| n.name == name.text)) {
            *r = Route { name: None, matcher: r.matcher.clone(), ..found.clone() };
        }
    }
    cfg
}

/// Конвертация без ошибок. YAML обязан загружаться `from_yaml`: это проверяется здесь всегда.
pub fn ok(src: &str) -> (Config, Vec<Diagnostic>) {
    let c = conv(src);
    let errs: Vec<&Diagnostic> = c
        .diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .collect();
    assert!(errs.is_empty(), "неожиданные ошибки: {errs:#?}");
    let yaml = c.yaml.expect("при отсутствии ошибок YAML должен быть");
    let cfg = match from_yaml(&yaml, "uniproxy.yaml") {
        Ok(cfg) => with_routes_in_place(cfg),
        Err(e) => panic!("сгенерированный YAML не загрузился: {e:?}\n{yaml}"),
    };
    (cfg, c.diagnostics)
}

/// Конвертация с ошибкой. YAML не выдаётся.
pub fn fail(src: &str) -> Vec<Diagnostic> {
    let c = conv(src);
    assert!(
        c.yaml.is_none(),
        "ожидалась ошибка, а YAML выдан:\n{}",
        c.yaml.unwrap_or_default()
    );
    assert!(
        c.diagnostics.iter().any(|d| d.severity == Severity::Error),
        "нет ни одной ошибки: {:#?}",
        c.diagnostics
    );
    c.diagnostics
}

pub fn has(d: &[Diagnostic], sev: Severity, line: usize, needle: &str) -> bool {
    d.iter()
        .any(|x| x.severity == sev && x.line == line && x.message.contains(needle))
}

pub fn has_warning(d: &[Diagnostic], line: usize, needle: &str) -> bool {
    has(d, Severity::Warning, line, needle)
}

pub fn has_error(d: &[Diagnostic], line: usize, needle: &str) -> bool {
    has(d, Severity::Error, line, needle)
}

pub fn site<'a>(cfg: &'a Config, host: &str) -> &'a Site {
    cfg.sites
        .iter()
        .find(|s| s.host == host)
        .unwrap_or_else(|| panic!("нет сайта {host}; есть: {:?}", hosts(cfg)))
}

pub fn hosts(cfg: &Config) -> Vec<String> {
    cfg.sites.iter().map(|s| s.host.clone()).collect()
}

pub fn proxy(route: &Route) -> &Proxy {
    match &route.action {
        Action::Proxy(p) => p,
        other => panic!("ожидался маршрут-проксирование, получено {other:?}"),
    }
}

/// Единственный маршрут сайта, проксирующий на бэкенды.
pub fn only_proxy(cfg: &Config, host: &str) -> Proxy {
    let s = site(cfg, host);
    assert_eq!(s.routes.len(), 1, "маршрутов у {host}: {:?}", s.routes);
    proxy(&s.routes[0]).clone()
}
