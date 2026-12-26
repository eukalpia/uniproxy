//! `filter bwlim-in|bwlim-out`, `filter-config`, and the `set-bandwidth-limit` rules.

use std::time::Duration;

use uniproxy_config::model::{BandwidthDef, BandwidthWay, Config, RuleText};

use crate::common::*;

fn texts(rules: &[RuleText]) -> Vec<&str> {
    rules.iter().map(|r| r.text.as_str()).collect()
}

fn limit<'a>(cfg: &'a Config, name: &str) -> &'a BandwidthDef {
    cfg.bandwidth.iter().find(|b| b.name == name).unwrap_or_else(|| panic!("{name}: {:?}", cfg.bandwidth))
}

const APP: &str = "backend app\n mode http\n server s1 10.0.0.1:80\n";

fn web(body: &str) -> String {
    format!("frontend web\n bind :8080\n mode http\n{body} default_backend app\n{APP}")
}

#[test]
fn the_example_of_the_manual() {
    let (cfg, _) = ok(&web(
        " filter bwlim-out limit-by-src key src table limit-by-src limit 10m\n\
         \x20filter bwlim-out limit-by-strm default-limit 1m default-period 1s\n\
         \x20http-request set-bandwidth-limit limit-by-strm\n\
         \x20http-request set-bandwidth-limit limit-by-strm limit 100k if { path_beg /internal }\n\
         \x20http-request set-bandwidth-limit limit-by-src\n",
    )
    .replace(APP, &format!("backend limit-by-src\n stick-table type ip size 1m expire 3600s store bytes_out_rate(1s)\n{APP}")));
    let by_src = limit(&cfg, "limit-by-src");
    assert_eq!((by_src.way, by_src.bytes, by_src.period), (BandwidthWay::Download, 10 << 20, Duration::from_secs(1)));
    assert_eq!((by_src.per.as_deref(), by_src.min_size), (Some("src"), 1460));
    let each = limit(&cfg, "limit-by-strm");
    assert_eq!((each.bytes, &each.per), (1 << 20, &None));
    let rules = ["set-bandwidth-limit limit-by-strm", "set-bandwidth-limit limit-by-strm limit 100k if { path_beg /internal }", "set-bandwidth-limit limit-by-src"];
    assert_eq!(texts(&cfg.sites[0].http_request), rules);
}

#[test]
fn the_period_is_that_of_the_rate_in_the_table_of_the_section() {
    let src = "frontend l4\n bind :2000\n mode tcp\n stick-table type ip size 1k store conn_cur,bytes_in_rate(500),bytes_out_rate(2s)\n\
               \x20filter bwlim-in up limit 3000 key src min-size 2896\n tcp-request content set-bandwidth-limit up\n default_backend db\n\
               backend db\n mode tcp\n server s1 10.0.0.1:5432\n";
    let (cfg, _) = ok(src);
    let up = limit(&cfg, "up");
    assert_eq!((up.way, up.bytes, up.period, up.min_size), (BandwidthWay::Upload, 3000, Duration::from_millis(500), 2896));
    assert_eq!(texts(&cfg.tcp[0].tcp_request), ["content set-bandwidth-limit up"]);
}

#[test]
fn sections_that_use_one_name_for_different_limits_keep_both() {
    let src = web(" filter bwlim-out x default-limit 1m default-period 1s\n http-request set-bandwidth-limit x\n")
        + " filter bwlim-out x default-limit 2m default-period 1m\n http-response set-bandwidth-limit x if { status 200 }\n";
    let (cfg, _) = ok(&src);
    assert_eq!(limit(&cfg, "x").bytes, 1 << 20);
    assert_eq!((limit(&cfg, "app-x").bytes, limit(&cfg, "app-x").period), (2 << 20, Duration::from_secs(60)));
    let site = &cfg.sites[0];
    assert_eq!(texts(&site.http_request), ["set-bandwidth-limit x"]);
    let of_responses: Vec<&str> = texts(&site.http_response).into_iter().chain(site.routes.iter().flat_map(|r| texts(&r.http_response))).collect();
    assert_eq!(of_responses, ["set-bandwidth-limit app-x if { status 200 }"]);
}

#[test]
fn two_frontends_with_one_limit_have_one() {
    let front = |name: &str, port: u16| {
        format!("frontend {name}\n bind :{port}\n mode tcp\n filter bwlim-out x default-limit 1m default-period 1s\n tcp-request content set-bandwidth-limit x\n default_backend db\n")
    };
    let (cfg, _) = ok(&format!("{}{}backend db\n mode tcp\n server s1 10.0.0.1:5432\n", front("a", 2000), front("b", 2001)));
    assert_eq!(cfg.bandwidth.len(), 1);
    assert!(cfg.tcp.iter().all(|t| texts(&t.tcp_request) == ["content set-bandwidth-limit x"]));
}

#[test]
fn the_new_syntax_is_off_until_it_is_enabled() {
    let (cfg, diags) = ok(&web(
        " filter-config bwlim-out id on enabled default-limit 1m default-period 1s\n\
         \x20filter-config bwlim-out id off default-limit 1m default-period 1s\n\
         \x20http-request set-bandwidth-limit on\n http-request set-bandwidth-limit off\n",
    ));
    assert_eq!(cfg.bandwidth.len(), 1);
    assert_eq!(texts(&cfg.sites[0].http_request), ["set-bandwidth-limit on"]);
    assert!(has_warning(&diags, 5, "без enabled"), "{diags:?}");
}

#[test]
fn what_cannot_be_kept_is_an_error_with_its_line() {
    let wrong = |line: &str, needle: &str| {
        let diags = fail(&web(&format!(" {line}\n")));
        assert!(has_error(&diags, 4, needle), "{line}: {diags:#?}");
    };
    wrong("filter trace", "только bwlim-in, bwlim-out и spoe");
    wrong("filter bwlim-out", "нужно имя");
    wrong("filter-config bwlim-out x default-limit 1m default-period 1s", "нужно имя");
    wrong("filter bwlim-out x default-limit 1m", "default-limit и default-period");
    wrong("filter bwlim-out x default-limit 1m default-period 1s key src", "default-limit и default-period");
    wrong("filter bwlim-out x limit 1m key src table nope", "нет stick-table с именем \"nope\"");
    wrong("filter bwlim-out x default-limit 0 default-period 1s", "неверный размер \"0\"");
    wrong("filter bwlim-out x default-limit 1m default-period 1s min-size 1m", "min-size");
    wrong("filter bwlim-out x default-limit 1m default-period 1s speed 5", "неизвестный параметр \"speed\"");
    wrong("http-request set-bandwidth-limit x", "нет такого фильтра");
    let table = " stick-table type ip size 1k store bytes_in_rate(1s)\n";
    let diags = fail(&web(&format!("{table} filter bwlim-out x limit 1m key src\n")));
    assert!(has_error(&diags, 5, "нет bytes_out_rate("), "{diags:#?}");
    let good = table.replace("in_rate", "out_rate");
    let diags = fail(&web(&format!("{good} filter bwlim-out x limit 1m key no_such_fetch\n")));
    assert!(has_error(&diags, 5, "no_such_fetch"), "{diags:#?}");
    let twice = " filter bwlim-out x default-limit 1m default-period 1s\n";
    assert!(has_error(&fail(&web(&format!("{twice}{twice}"))), 5, "уже есть"));
}

/// `filter compression|comp-res|cache|fcgi-app` only order filters: the section reads as without.
#[test]
fn filters_that_only_name_what_is_done_anyway_change_nothing() {
    let without = ok(&web(""));
    for line in ["filter compression", "filter comp-res", "filter cache static", "filter fcgi-app php"] {
        let with = ok(&web(&format!(" {line}\n")));
        assert_eq!(with.0, without.0, "{line}");
        assert_eq!(with.1.len(), without.1.len(), "{line}: {:?}", with.1);
    }
}
