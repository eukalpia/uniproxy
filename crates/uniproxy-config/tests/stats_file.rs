//! `stats_file`: the file of the counters (HAProxy `stats-file`), a path that is not empty.

use uniproxy_config::from_yaml;

#[test]
fn the_path_is_kept_as_written() {
    let c = from_yaml("stats_file: /var/lib/uniproxy/counters.stats\nsites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:80\n", "config.yaml").unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(c.stats_file.as_deref(), Some(std::path::Path::new("/var/lib/uniproxy/counters.stats")));
}

#[test]
fn without_it_there_is_no_file() {
    let c = from_yaml("sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:80\n", "config.yaml").unwrap_or_else(|e| panic!("{e:?}"));
    assert!(c.stats_file.is_none());
}

#[test]
fn an_empty_path_is_an_error_with_its_place() {
    let e = from_yaml("stats_file: \"\"\nsites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:80\n", "config.yaml").expect_err("an error");
    let text = format!("{e:?}");
    assert!(text.contains("stats_file"), "{text}");
}
