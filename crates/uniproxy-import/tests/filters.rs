//! `filter-config` with `filter-enable`, `filter-disable` and `filter-sequence`.

use uniproxy_config::model::Config;

use crate::common::*;

/// A site whose frontend and backend have these lines.
fn src(defaults: &str, front: &str, back: &str) -> String {
    format!(
        "defaults base\n    mode http\n{defaults}frontend web from base\n    bind :8080\n    acl a hdr(host) -i a.example.com\n    use_backend app if a\n{front}\
         defaults other\n    mode http\nbackend app\n    mode http\n{back}    server s1 10.0.0.1:80\n"
    )
}

fn limits(cfg: &Config) -> Vec<&str> {
    cfg.bandwidth.iter().map(|b| b.name.as_str()).collect()
}

const TWO: &str = "    filter-config bwlim-out id a default-limit 1m default-period 1s\n    filter-config bwlim-out id b enabled default-limit 2m default-period 1s\n";

#[test]
fn a_filter_is_on_as_the_last_word_about_it_says() {
    let on = |front: &str| {
        let (cfg, _) = ok(&src(TWO, front, ""));
        limits(&cfg).into_iter().map(str::to_owned).collect::<Vec<_>>()
    };
    assert_eq!(on(""), ["b"]);
    assert_eq!(on("    filter-enable bwlim-out/a\n"), ["a", "b"]);
    assert_eq!(on("    filter-disable bwlim-out/b\n    filter-enable bwlim-out/a\n"), ["a"]);
    assert_eq!(on("    filter-disable bwlim-out\n    filter-enable bwlim-out/b\n"), ["b"], "the last one wins");
    assert_eq!(on("    filter-enable bwlim-out/a bwlim-out/b\n    filter-disable bwlim-out/b bwlim-out/a\n"), [""; 0]);
}

/// The one of the section itself takes the place of the inherited one, with its own settings.
#[test]
fn an_inherited_filter_is_replaced_by_one_of_the_same_name() {
    let own = "    filter-config bwlim-out id b default-limit 5m default-period 1s\n    filter-enable bwlim-out/b\n";
    let (cfg, _) = ok(&src(TWO, own, ""));
    assert_eq!((limits(&cfg), cfg.bandwidth[0].bytes), (vec!["b"], 5 << 20));
}

#[test]
fn compression_and_the_cache_are_switched_too() {
    let compress = |back: &str| ok(&src("", "", back)).0.sites[0].compress.is_some();
    let lines = "    compression algo gzip\n";
    assert!(compress(lines));
    assert!(compress(&format!("{lines}    filter-config http-comp-res enabled\n")));
    assert!(!compress(&format!("{lines}    filter-config http-comp-res\n")), "declared, but off");
    assert!(compress(&format!("{lines}    filter-config http-comp-res\n    filter-enable http-comp-res\n")));

    let cached = |back: &str| {
        let text = src("", "", &format!("    http-request cache-use c\n    http-response cache-store c\n{back}"));
        ok(&format!("cache c\n    total-max-size 4\n{text}")).0.sites[0].cache.is_some()
    };
    assert!(cached("    filter-config cache-store id c enabled\n"));
    assert!(!cached("    filter-config cache-store id c enabled\n    filter-disable cache-store/c\n"));
}

#[test]
fn a_filter_that_is_not_there_is_an_error() {
    let wrong = |front: &str, needle: &str| {
        let diags = fail(&src(TWO, front, ""));
        assert!(diags.iter().any(|d| d.message.contains(needle)), "{front}: {diags:?}");
    };
    wrong("    filter-enable bwlim-out/c\n", "нет filter-config для \"bwlim-out/c\"");
    wrong("    filter-disable spoe\n", "нет filter-config для \"spoe\"");
    wrong("    filter-enable\n", "нужен КЛАСС");
}

/// The order is fixed: it is said when another one is wanted, and only then.
#[test]
fn a_sequence_that_is_ours_anyway_is_silent() {
    let told = |line: &str| {
        let (_, diags) = ok(&src(TWO, &format!("    {line}\n"), ""));
        diags.iter().any(|d| d.message.contains("filter-sequence"))
    };
    assert!(!told("filter-sequence response bwlim-out/b:after(http-comp-res) http-comp-res:after(decomp-res)"));
    assert!(!told("filter-sequence global bwlim-out/b:before(http-comp-res)"));
    assert!(told("filter-sequence response bwlim-out/b:before(http-comp-res)"));
    assert!(told("filter-sequence request bwlim-out/b:after(http-comp-res)"), "not on that side");
    for bad in ["filter-sequence response", "filter-sequence sideways a:before(b)", "filter-sequence response bwlim-out/b:beside(spoe)"] {
        assert!(fail(&src(TWO, &format!("    {bad}\n"), "")).iter().any(|d| d.message.contains("filter-sequence")), "{bad}");
    }
}

/// The line only names what `use-fcgi-app` does. Without the filter the application would not hear
/// of the request at all.
#[test]
fn the_filter_of_a_fastcgi_application_cannot_be_off() {
    ok(&src("", "", "    filter-config fcgi id php enabled\n"));
    for off in ["    filter-config fcgi id php\n", "    filter-config fcgi id php enabled\n    filter-disable fcgi\n"] {
        assert!(fail(&src("", "", off)).iter().any(|d| d.message.contains("filter-config fcgi php")), "{off}");
    }
}
