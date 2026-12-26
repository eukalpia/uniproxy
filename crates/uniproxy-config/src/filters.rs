//! Which filters work on the traffic of a route or a TCP listener, by the names of HAProxy: for `show
//! filter instances` of the runtime API. Here a filter is no line of its own: it is there when its
//! block is.

use std::sync::Arc;

use crate::Config;
use crate::model::{BandwidthWay, CompressAlgo, Decompress, FastcgiSource, Opening, Proxy, Route, RuleText, Site, TcpListener};

/// A filter at work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    /// `spoe`, `http-comp-res`, ...
    pub class: &'static str,
    pub id: Option<String>,
    /// What it is set to.
    pub args: String,
}

impl Filter {
    fn new(class: &'static str, id: Option<&str>, args: String) -> Filter {
        Filter { class, id: id.map(str::to_owned), args }
    }
}

/// The filters of a route to servers.
pub fn of_route(config: &Config, site: &Site, route: &Route, proxy: &Proxy) -> Arc<[Filter]> {
    let mut all = agents([&site.spoe, &route.spoe]);
    if let Some(d) = &site.decompress {
        all.extend(decompression(d));
    }
    if let Some(c) = &site.compress {
        let algorithms: Vec<&str> = c.algorithms.iter().map(|a| name_of(*a)).collect();
        all.extend(c.requests.map(|algo| Filter::new("http-comp-req", None, format!("algo-req {}", name_of(algo)))));
        all.push(Filter::new("http-comp-res", None, format!("algo-res {}", algorithms.join(" "))));
    }
    if site.cache.is_some() {
        all.push(Filter::new("cache-store", Some(&site.host), String::new()));
    }
    let rules = [&site.http_request, &site.http_response, &route.http_request, &route.http_response];
    all.extend(bandwidth(config, rules.into_iter().flatten()));
    if let Some(app) = proxy.fastcgi.as_ref().filter(|app| app.is_fastcgi()) {
        all.push(match &app.source {
            FastcgiSource::Named(name) => Filter::new("fcgi", Some(name), String::new()),
            FastcgiSource::Inline(_) => Filter::new("fcgi", Some(&site.host), String::new()),
        });
    }
    all.into()
}

/// Those of a TCP listener, which its routes share.
pub fn of_listener(config: &Config, listener: &TcpListener) -> Arc<[Filter]> {
    let mut all = agents([&listener.spoe]);
    all.extend(bandwidth(config, listener.tcp_request.iter().chain(&listener.tcp_response)));
    all.into()
}

fn agents<const N: usize>(lists: [&Vec<RuleText>; N]) -> Vec<Filter> {
    let mut all: Vec<Filter> = Vec::new();
    for engine in lists.into_iter().flatten() {
        if !all.iter().any(|f| f.id.as_deref() == Some(&engine.text)) {
            all.push(Filter::new("spoe", Some(&engine.text), format!("engine {}", engine.text)));
        }
    }
    all
}

fn decompression(d: &Decompress) -> impl Iterator<Item = Filter> {
    let algorithms: Vec<&str> = d.algorithms.iter().map(|a| name_of(*a)).collect();
    let algorithms = algorithms.join(" ");
    let mode = |how: Opening| match how {
        Opening::Off => None,
        Opening::Auto => Some("auto"),
        Opening::Always => Some("always"),
    };
    [("decomp-req", mode(d.request)), ("decomp-res", mode(d.response))]
        .into_iter()
        .filter_map(move |(class, mode)| Some(Filter::new(class, None, format!("algo {algorithms} mode {}", mode?))))
}

/// The limits that the rules name (`set-bandwidth-limit NAME`).
fn bandwidth<'c>(config: &'c Config, rules: impl Iterator<Item = &'c RuleText>) -> Vec<Filter> {
    let named: Vec<&str> = rules.filter_map(|r| r.text.split_once("set-bandwidth-limit")?.1.split_whitespace().next()).collect();
    let used = config.bandwidth.iter().filter(|b| named.contains(&b.name.as_str()));
    used.map(|b| {
        let class = if b.way == BandwidthWay::Upload { "bwlim-in" } else { "bwlim-out" };
        let args = match &b.per {
            Some(key) => format!("limit {} key {key}", b.bytes),
            None => format!("default-limit {} default-period {}ms", b.bytes, b.period.as_millis()),
        };
        Filter::new(class, Some(&b.name), args)
    })
    .collect()
}

fn name_of(algo: CompressAlgo) -> &'static str {
    match algo {
        CompressAlgo::Brotli => "br",
        CompressAlgo::Gzip => "gzip",
        CompressAlgo::Deflate => "deflate",
    }
}
