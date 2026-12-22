//! Превращение разобранных секций в модель UniProxy: сайты с маршрутами и TCP-листенеры.
//!
//! Правила порядка HAProxy: сначала `http-request redirect` фронтенда, затем `use_backend` по порядку,
//! затем `default_backend` последним. Каждый сайт получает маршруты из всех правил, которые
//! касаются его хоста (правила без хоста касаются всех сайтов фронтенда).

mod backend;
mod headers;
mod health;
mod host;
mod http;
mod rate;
mod rules;
mod site;
mod tcp;
mod timeouts;
mod validate;

use self::http::http_frontend;
use self::tcp::tcp_frontend;
use crate::extras::CacheDef;
use crate::interp::{Ctx, Mode, Proxy};
use std::collections::{HashMap, HashSet};
use uniproxy_config::model::{Address, Site, TcpListener, TlsMode, UserlistDef};

/// Итог построения: адреса listener-ов, сайты и TCP-листенеры.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Built {
    pub http: Address,
    pub https: Address,
    pub sites: Vec<Site>,
    pub tcp: Vec<TcpListener>,
    pub userlists: Vec<UserlistDef>,
}

pub fn build(
    proxies: &[Proxy],
    caches: &HashMap<String, CacheDef>,
    userlists: Vec<UserlistDef>,
    cx: &mut Ctx<'_>,
) -> Built {
    let lists: HashSet<String> = userlists.iter().map(|u| u.name.clone()).collect();
    let backends: HashMap<&str, &Proxy> = proxies
        .iter()
        .filter(|p| p.is_backend())
        .filter_map(|p| p.name.as_deref().map(|n| (n, p)))
        .collect();

    let mut http: Option<(Address, usize)> = None;
    let mut https: Option<(Address, usize)> = None;
    let mut sites: Vec<Site> = Vec::new();
    let mut site_line: HashMap<String, usize> = HashMap::new();
    let mut tcp: Vec<TcpListener> = Vec::new();

    for p in proxies.iter().filter(|p| p.is_frontend()) {
        match p.mode {
            Mode::Http => {
                for b in &p.binds {
                    let slot = if b.ssl { &mut https } else { &mut http };
                    let label = if b.ssl { "HTTPS" } else { "HTTP" };
                    match slot {
                        None => *slot = Some((b.addr.clone(), b.line)),
                        Some((addr, _)) if *addr == b.addr => {}
                        Some((addr, first)) => {
                            let msg = format!(
                                "несколько {label}-адресов не переносится: UniProxy слушает один адрес {label} (уже {}, строка {first})",
                                addr_text(addr)
                            );
                            cx.diags.error(b.line, msg);
                        }
                    }
                }
                for (site, line) in http_frontend(p, &backends, caches, &lists, cx) {
                    if let Some(first) = site_line.get(&site.host) {
                        // Пара фронтендов HTTP и HTTPS с одинаковыми правилами — один сайт.
                        let twin = sites.iter_mut().find(|s| s.host == site.host);
                        if let Some(twin) = twin
                            && same_but_tls(twin, &site)
                        {
                            if twin.tls == TlsMode::Off {
                                twin.tls = site.tls;
                            }
                            continue;
                        }
                        let msg = format!(
                            "хост {} уже обслуживается фронтендом на строке {first}: UniProxy держит один набор маршрутов на хост",
                            site.host
                        );
                        cx.diags.error(line, msg);
                        continue;
                    }
                    site_line.insert(site.host.clone(), line);
                    sites.push(site);
                }
            }
            Mode::Tcp => tcp.extend(tcp_frontend(p, &backends, &lists, cx)),
        }
    }

    let http_addr = match http {
        Some((a, _)) => a,
        None => {
            cx.diags.warn(0, "UniProxy всегда открывает HTTP на :80: в конфиге нет HTTP-bind на этом порту, формат не умеет его отключить — закройте порт файрволом");
            Address::Any { port: 80 }
        }
    };
    let https_addr = match https {
        Some((a, _)) => a,
        None => {
            cx.diags.warn(0, "UniProxy всегда открывает HTTPS на :443: в конфиге нет TLS-bind, формат не умеет его отключить — закройте порт файрволом");
            Address::Any { port: 443 }
        }
    };

    Built {
        http: http_addr,
        https: https_addr,
        sites,
        tcp,
        userlists,
    }
}

/// Отличаются ли сайты только TLS (и местом в исходном файле).
fn same_but_tls(a: &Site, b: &Site) -> bool {
    let text = |s: &Site| crate::emit::site_text(&Site { tls: TlsMode::Off, ..s.clone() });
    (a.tls == TlsMode::Off || b.tls == TlsMode::Off || a.tls == b.tls) && text(a) == text(b)
}

fn addr_text(a: &Address) -> String {
    match a {
        Address::Any { port } => format!(":{port}"),
        Address::Ip(sa) => sa.to_string(),
        Address::Name { host, port } => format!("{host}:{port}"),
        Address::Unix(path) => format!("unix:{}", path.display()),
    }
}

/// Цель маршрутизации по умолчанию: `default_backend`, а для `listen` — сам себя.
fn default_target(p: &Proxy) -> Option<(String, usize)> {
    if let Some(d) = &p.default_backend {
        return Some(d.clone());
    }
    if p.kind == crate::sections::Kind::Listen && !p.servers.is_empty() {
        return p.name.clone().map(|n| (n, p.line));
    }
    None
}
