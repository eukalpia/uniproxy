//! `cache.stale`, `keep`, `coalesce`, `slice` and `valid` of a site.

use std::time::Duration;

use uniproxy_config::from_yaml;
use uniproxy_config::model::{ByteSize, CacheStale, SiteCache};

const HOUR: u64 = 3600;

fn cache(keys: &str) -> SiteCache {
    let src = format!("sites:\n  a.com:\n    to: 1.2.3.4:80\n    cache: {{ size: 100m{keys} }}\n");
    from_yaml(&src, "config.yaml").unwrap_or_else(|e| panic!("{e:#?}\n{src}")).sites.remove(0).cache.unwrap()
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

#[test]
fn without_the_keys_all_is_as_it_was() {
    let c = cache("");
    assert_eq!((c.stale, c.keep, c.coalesce, c.slice, c.valid, c.max_age), (None, Duration::ZERO, None, None, Vec::new(), secs(60)));
}

#[test]
fn the_keys_are_read() {
    let stale = |if_error, while_revalidate, max, after, statuses: &[u16]| Some(CacheStale { if_error: secs(if_error), while_revalidate: secs(while_revalidate), max: secs(max), after: secs(after), statuses: statuses.to_vec() });
    let usual = &[500, 502, 503, 504][..];
    assert_eq!(cache(", stale: { if_error: 24h, while_revalidate: 1h }").stale, stale(24 * HOUR, HOUR, 168 * HOUR, 2, usual));
    assert_eq!(cache(", stale: { if_error: 1000h }").stale, stale(1000 * HOUR, 0, 1000 * HOUR, 2, usual), "the server may ask for as much as the operator");
    assert_eq!(cache(", stale: { if_error: 1h, max: 10m, after: 1s, statuses: [503, 429] }").stale, stale(HOUR, 0, 600, 1, &[503, 429]));
    assert_eq!(cache(", stale: {}").stale, stale(0, 0, 168 * HOUR, 2, usual), "what the server asks for");
    assert_eq!(cache(", keep: 168h").keep, secs(168 * HOUR));
    assert_eq!((cache(", coalesce: true").coalesce, cache(", coalesce: false").coalesce), (Some(secs(5)), None));
    assert_eq!((cache(", coalesce: { wait: 10s }").coalesce, cache(", coalesce: {}").coalesce), (Some(secs(10)), Some(secs(5))));
    assert_eq!(cache(", max_object: 10m, slice: 4m").slice, Some(ByteSize(4 << 20)));
    assert_eq!(cache(", disk: { path: /c, size: 1g }, slice: 4m").slice, Some(ByteSize(4 << 20)));
}

#[test]
fn a_time_by_status_raises_the_default_of_max_age() {
    let c = cache(", valid: { 200: 1h, 301: 2h, 404: 1m, 410: own }");
    assert_eq!(c.valid, [(200, secs(HOUR)), (301, secs(2 * HOUR)), (404, secs(60)), (410, Duration::ZERO)]);
    assert_eq!(c.max_age, secs(2 * HOUR));
    assert_eq!(cache(", valid: { 404: 10s }").max_age, secs(60));
    assert_eq!(cache(", valid: { 404: 10s }, max_age: 10s").max_age, secs(10));
}

#[test]
fn what_is_wrong_is_told_at_its_place() {
    let one = |line: &str, expected: &str| {
        let src = format!("sites:\n  a.com:\n    to: 1.2.3.4:80\n    cache:\n      size: 100m\n      {line}\n");
        let errors: Vec<String> = from_yaml(&src, "config.yaml").err().into_iter().flatten().map(|e| e.to_string()).collect();
        assert_eq!(errors.len(), 1, "{line}: {errors:?}");
        assert!(errors[0].starts_with(expected), "{line}: {errors:?}");
    };
    one("valid: { 206: 1h }", "config.yaml:6:16: valid: ответ с кодом \"206\" не хранится");
    one("valid: { any: 1h }", "config.yaml:6:16: valid: ответ с кодом \"any\" не хранится");
    one("stale: { if_errors: 1h }", "config.yaml:6:16: неизвестный ключ \"if_errors\"");
    one("stale: { after: 0s }", "config.yaml:6:23: длительность должна быть больше 0");
    one("stale: { statuses: [200] }", "config.yaml:6:27: statuses: \"200\" не ошибка сервера");
    one("stale: true", "config.yaml:6:14: ожидался блок");
    one("coalesce: { wait: 0s }", "config.yaml:6:25: длительность должна быть больше 0");
    one("coalesce: 5s", "config.yaml:6:17: ожидалось true или false");
    one("slice: 100k", "config.yaml:6:14: slice: от 1m до 256m");
    one("slice: 4m", "config.yaml:6:14: кусок (slice) не поместится в кеш");
}

#[test]
fn a_time_by_status_cannot_be_longer_than_max_age() {
    let src = "sites:\n  a.com:\n    to: 1.2.3.4:80\n    cache: { size: 100m, max_age: 10m, valid: { 200: 1h, 404: 1m } }\n";
    let errors = from_yaml(src, "config.yaml").unwrap_err();
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].to_string().starts_with("config.yaml:4:54: valid 200: срок больше max_age"), "{}", errors[0]);
}
