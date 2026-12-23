//! Масштабирование: стоимость поиска не должна расти с числом сайтов.
//! Тест `#[ignore]`: запускать в release, `cargo test -p uniproxy-route --release -- --ignored --nocapture`.

use crate::support;

use std::hint::black_box;
use std::time::Instant;

use support::{config, headers, proxy_route, site};
use uniproxy_config::model::PathMatch;
use uniproxy_route::{RequestView, Router};

const LOOKUPS: usize = 1_000_000;

fn build(n: usize) -> (Router, Vec<String>) {
    let sites: Vec<_> = (0..n)
        .map(|i| site(&format!("site{i}.example.com"), vec![proxy_route(PathMatch::Prefix("/v1".into()), "up")]))
        .collect();
    let hosts = (0..n).map(|i| format!("site{i}.example.com:443")).collect();
    (Router::build(&config(sites)), hosts)
}

/// Наносекунд на поиск сайта по имени (точное совпадение).
fn ns_per_site_lookup(r: &Router, hosts: &[String]) -> f64 {
    let start = Instant::now();
    let mut hits = 0usize;
    for i in 0..LOOKUPS {
        let h = &hosts[i % hosts.len()];
        if black_box(r.site(black_box(h.as_bytes()))).is_some() {
            hits += 1;
        }
    }
    let elapsed = start.elapsed();
    assert_eq!(hits, LOOKUPS);
    elapsed.as_nanos() as f64 / LOOKUPS as f64
}

/// Наносекунд на полный поиск маршрута (сайт уже известен).
fn ns_per_route_lookup(r: &Router, sites: &[uniproxy_route::SiteId]) -> f64 {
    let h = headers(&[]);
    let start = Instant::now();
    let mut hits = 0usize;
    for i in 0..LOOKUPS {
        let req = RequestView { method: b"GET", path: b"/v1/items/42", query: b"", headers: &h };
        if black_box(r.route(black_box(sites[i % sites.len()]), black_box(&req))).is_some() {
            hits += 1;
        }
    }
    let elapsed = start.elapsed();
    assert_eq!(hits, LOOKUPS);
    elapsed.as_nanos() as f64 / LOOKUPS as f64
}

#[test]
#[ignore = "бенчмарк: запускать в release с --ignored"]
fn lookup_cost_does_not_grow_with_site_count() {
    let (r1, h1) = build(1);
    let (r10k, h10k) = build(10_000);
    let s1: Vec<_> = h1.iter().map(|h| r1.site(h.as_bytes()).unwrap()).collect();
    let s10k: Vec<_> = h10k.iter().map(|h| r10k.site(h.as_bytes()).unwrap()).collect();

    // Прогрев.
    ns_per_site_lookup(&r1, &h1);
    ns_per_site_lookup(&r10k, &h10k);

    let site_1 = ns_per_site_lookup(&r1, &h1);
    let site_10k = ns_per_site_lookup(&r10k, &h10k);
    let route_1 = ns_per_route_lookup(&r1, &s1);
    let route_10k = ns_per_route_lookup(&r10k, &s10k);

    println!("site() lookup:  1 site = {site_1:.1} ns, 10 000 sites = {site_10k:.1} ns");
    println!("route() lookup: 1 site = {route_1:.1} ns, 10 000 sites = {route_10k:.1} ns");

    let ratio_site = site_10k.max(site_1) / site_10k.min(site_1);
    let ratio_route = route_10k.max(route_1) / route_10k.min(route_1);
    assert!(ratio_site < 2.0, "site(): соотношение {ratio_site:.2}");
    assert!(ratio_route < 2.0, "route(): соотношение {ratio_route:.2}");
}
