//! uniproxy-route
//! Выбор сайта и маршрута по запросу. Sans-IO: без сети, без времени.
//!
//! Схема поиска:
//! - сайт: `Router::site` — хеш-таблица точных имён и хеш-таблица `*.` шаблонов. Стоимость
//!   поиска не зависит от числа сайтов (кроме роста самой таблицы, O(1) в среднем);
//! - маршрут: `Router::route` перебирает маршруты одного сайта по порядку объявления.
//!   Стоимость ограничена числом маршрутов этого сайта и не зависит от других сайтов.
//!
//! Поиск не аллоцирует: имя хоста приводится к нижнему регистру во временный стековый буфер.
#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

mod host;
mod matcher;
mod path;

use std::collections::HashMap;

use uniproxy_config::model::{Action, ByName, Config, PathMatch, Route, Site};

pub use host::{MAX_HOST_LEN, host_name};
pub use path::{is_suspicious_path, plain_path};

/// Индекс сайта в `Router`. Выдаётся только `Router::build`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SiteId(u32);

/// Индекс маршрута, сквозной по всем сайтам. Выдаётся только `Router::build`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RouteId(u32);

impl SiteId {
    /// Position of the site in `Config::sites`.
    pub fn index(self) -> usize {
        self.0 as usize
    }
}

impl RouteId {
    /// Dense index over all routes of all sites: `0..Router::route_count()`.
    pub fn index(self) -> usize {
        self.0 as usize
    }

    /// The id with this dense index (as returned by [`RouteId::index`]).
    pub fn from_index(i: usize) -> RouteId {
        RouteId(u32::try_from(i).expect("route index fits u32"))
    }
}

/// Доступ к заголовкам запроса. Реализует HTTP-слой.
///
/// Контракт: `name` приходит в нижнем регистре; реализация сравнивает имена без учёта
/// регистра.
pub trait HeaderLookup {
    /// Whether `ok` holds for the value of some field with this name (false when there is none).
    /// Every field counts: HAProxy's `req.hdr` ACLs try all of them.
    fn any(&self, name: &[u8], ok: &mut dyn FnMut(&[u8]) -> bool) -> bool;
}

/// Вид запроса для сопоставления. Всё в сырых байтах, без декодирования процентов: путь приводит к
/// одному виду сам роутер ([`plain_path`]).
#[derive(Clone, Copy)]
pub struct RequestView<'a> {
    /// Метод, например `GET` (регистр важен).
    pub method: &'a [u8],
    /// Путь без строки запроса, например `/v1/items`.
    pub path: &'a [u8],
    /// Строка запроса без `?`, например `a=1&b`. Пустая, если её нет.
    pub query: &'a [u8],
    pub headers: &'a dyn HeaderLookup,
}

/// Which sites a request may be for: those of the address that it has come to. It sees no others,
/// whatever host it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Scope(u32);

impl Scope {
    /// The sites of `listen.http`, `listen.https` and `listen.http3`.
    pub const MAIN: Scope = Scope(0);

    /// The sites of the `i`-th of `listen.more`.
    pub fn more(i: usize) -> Scope {
        Scope(u32::try_from(i + 1).expect("addresses fit u32"))
    }
}

/// The sites of one scope, by their hosts.
#[derive(Debug, Default)]
struct Hosts {
    /// Точные имена хостов в нижнем регистре.
    exact: HashMap<Box<[u8]>, SiteId>,
    /// Шаблоны `*.example.com`, ключ — суффикс без первой метки (`example.com`).
    wildcard: HashMap<Box<[u8]>, SiteId>,
    /// Сайт `*`: для запросов, чей хост не подошёл никому.
    fallback: Option<SiteId>,
}

impl Hosts {
    fn add(&mut self, host: &str, id: SiteId) {
        let host = host.to_ascii_lowercase();
        match host.strip_prefix("*.") {
            _ if host == "*" => _ = self.fallback.get_or_insert(id),
            Some(suffix) => _ = self.wildcard.entry(suffix.as_bytes().into()).or_insert(id),
            None => _ = self.exact.entry(host.as_bytes().into()).or_insert(id),
        }
    }

    fn named(&self, host: &[u8]) -> Option<SiteId> {
        let mut buf = [0u8; host::MAX_HOST_LEN];
        let name = host::host_name(host, &mut buf)?;
        if let Some(&id) = self.exact.get(name) {
            return Some(id);
        }
        // `*.example.com` матчит ровно одну метку: `a.example.com`, но не `example.com`
        // и не `a.b.example.com`. Поэтому кандидат один: суффикс после первой метки.
        let dot = name.iter().position(|&b| b == b'.')?;
        if dot == 0 {
            return None;
        }
        let suffix = &name[dot + 1..];
        if suffix.is_empty() {
            return None;
        }
        self.wildcard.get(suffix).copied()
    }
}

/// Место маршрута: сайт и индекс в его списке `routes`.
#[derive(Debug, Clone, Copy)]
struct Slot {
    site: u32,
    local: u32,
}

/// Готовый к поиску роутер. Неизменяемый, `Send + Sync`, строится один раз на загрузку конфига.
#[derive(Debug)]
pub struct Router {
    sites: Vec<Site>,
    /// By [`Scope`]: the main addresses first, then each of `listen.more`.
    hosts: Vec<Hosts>,
    /// Для сайта: `RouteId` его первого маршрута.
    route_base: Vec<u32>,
    /// Для `RouteId`: сайт и индекс маршрута в нём.
    route_slots: Vec<Slot>,
}

/// The path of a route is compared with the one spelling of the path of a request, so it has to have
/// that as well.
fn spell_plainly(path: &mut PathMatch) {
    let (PathMatch::Exact(text) | PathMatch::Prefix(text)) = path;
    if let Some(plain) = plain_path(text.as_bytes()).and_then(|p| String::from_utf8(p.into_owned()).ok()) {
        *text = plain;
    }
}

impl Router {
    /// Строит роутер из конфига. Конфиг должен пройти `uniproxy_config::from_yaml`.
    ///
    /// Имена сайтов приводятся к нижнему регистру. Если два сайта одного адреса дают одно имя (чего
    /// `from_yaml` не допускает), побеждает первый; сайт на адресе, которого нет, не найти ниоткуда.
    ///
    /// # Panics
    /// Если сайтов или маршрутов больше `u32::MAX`.
    pub fn build(config: &Config) -> Router {
        let mut sites = config.sites.clone();
        sites.iter_mut().flat_map(|s| &mut s.routes).for_each(|r| spell_plainly(&mut r.matcher.path));
        let mut hosts: Vec<Hosts> = Vec::new();
        hosts.resize_with(1 + config.listen.more.len(), Hosts::default);
        let mut route_base = Vec::with_capacity(sites.len());
        let mut route_slots = Vec::new();

        for (i, site) in sites.iter().enumerate() {
            let id = SiteId(u32::try_from(i).expect("слишком много сайтов"));
            let scope = match &site.listener {
                None => Some(0),
                Some(name) => config.listen.more.iter().position(|l| l.name == *name).map(|i| i + 1),
            };
            if let Some(scope) = scope {
                hosts[scope].add(&site.host, id);
            }
            route_base.push(u32::try_from(route_slots.len()).expect("слишком много маршрутов"));
            for local in 0..site.routes.len() {
                route_slots.push(Slot {
                    site: id.0,
                    local: u32::try_from(local).expect("слишком много маршрутов"),
                });
            }
        }
        // Проверка, что все RouteId помещаются в u32.
        u32::try_from(route_slots.len()).expect("слишком много маршрутов");

        Router {
            sites,
            hosts,
            route_base,
            route_slots,
        }
    }

    /// Находит сайт главных адресов по значению заголовка `Host` или `:authority`. См. [`Router::site_in`].
    pub fn site(&self, host: &[u8]) -> Option<SiteId> {
        self.site_in(Scope::MAIN, host)
    }

    /// Находит сайт по значению заголовка `Host` или `:authority` среди тех, что стоят на адресе `scope`.
    ///
    /// Порядок: точное имя, затем `*.` шаблон (ровно одна метка), затем сайт `*`. Порт,
    /// завершающая точка и регистр игнорируются. Имя длиннее 255 байт, пустое или с лишними
    /// двоеточиями подходит только сайту `*`.
    ///
    /// # Panics
    /// Если `scope` не из конфига этого роутера.
    pub fn site_in(&self, scope: Scope, host: &[u8]) -> Option<SiteId> {
        let hosts = &self.hosts[scope.0 as usize];
        hosts.named(host).or(hosts.fallback)
    }

    /// Первый маршрут сайта, чьи условия совпали с запросом.
    ///
    /// Маршруты проверяются в порядке объявления, побеждает первый совпавший. Это отличается
    /// от HAProxy, где `use_backend` тоже идёт по порядку, но правила обычно строятся через
    /// `map` и ACL. Здесь нет приоритета по специфичности: широкий префикс, объявленный
    /// раньше точного пути, его перекрывает.
    ///
    /// Путь, который `is_suspicious_path` считает подозрительным, не совпадает ни с одним
    /// маршрутом (`None`). HTTP-слой должен отвечать 400 до вызова.
    /// `None` и для несуществующего сайта.
    pub fn route(&self, site: SiteId, req: &RequestView<'_>) -> Option<RouteId> {
        self.route_usable(site, req, |_| true)
    }

    /// [`route`](Router::route), but those that match and are not `usable` are passed over.
    pub fn route_usable(&self, site: SiteId, req: &RequestView<'_>, mut usable: impl FnMut(RouteId) -> bool) -> Option<RouteId> {
        let path = plain_path(req.path)?;
        let req = &RequestView { path: &path, ..*req };
        let s = self.sites.get(site.0 as usize)?;
        let base = self.route_base[site.0 as usize];
        s.routes
            .iter()
            .enumerate()
            .filter(|(_, r)| r.by_name != ByName::Only && matcher::route_matches(&r.matcher, req))
            .map(|(i, _)| RouteId(base + i as u32))
            .find(|&id| usable(id))
    }

    /// Действие маршрута.
    ///
    /// # Panics
    /// Если `route` выдан другим роутером.
    pub fn action(&self, route: RouteId) -> &Action {
        &self.route_config(route).action
    }

    /// Весь маршрут, включая правила заголовков.
    ///
    /// # Panics
    /// Если `route` выдан другим роутером.
    pub fn route_config(&self, route: RouteId) -> &Route {
        let slot = self.route_slots[route.0 as usize];
        &self.sites[slot.site as usize].routes[slot.local as usize]
    }

    /// Сайт по `SiteId`.
    ///
    /// # Panics
    /// Если `site` выдан другим роутером.
    /// The site a route belongs to.
    pub fn site_of(&self, route: RouteId) -> SiteId {
        SiteId(self.route_slots[route.0 as usize].site)
    }

    /// Number of routes over all sites; every `RouteId::index()` is below it.
    pub fn route_count(&self) -> usize {
        self.route_slots.len()
    }

    /// All route ids, in site order then route order.
    pub fn route_ids(&self) -> impl Iterator<Item = RouteId> + '_ {
        (0..self.route_slots.len() as u32).map(RouteId)
    }

    /// All sites, by [`SiteId::index`].
    pub fn sites(&self) -> &[Site] {
        &self.sites
    }

    pub fn site_config(&self, site: SiteId) -> &Site {
        &self.sites[site.0 as usize]
    }
}
