//! `stats-file <file>`: the file of the counters, kept as `stats_file` of the output.

use crate::common::*;

const BACKEND: &str = "defaults\n\
\x20   mode http\n\
frontend web\n\
\x20   bind :8080\n\
\x20   default_backend app\n\
backend app\n\
\x20   server s1 10.0.0.1:8080\n";

#[test]
fn the_file_comes_across_as_written() {
    let src = format!("global\n\x20   stats-file /var/lib/uniproxy/counters.stats\n{BACKEND}");
    let (cfg, d) = ok(&src);
    assert_eq!(cfg.stats_file.as_deref(), Some(std::path::Path::new("/var/lib/uniproxy/counters.stats")));
    assert!(d.is_empty(), "{d:?}");
}

#[test]
fn a_relative_file_is_named_as_relative_to_the_config() {
    let src = format!("global\n\x20   stats-file counters.stats\n{BACKEND}");
    let (cfg, d) = ok(&src);
    assert_eq!(cfg.stats_file.as_deref(), Some(std::path::Path::new("counters.stats")));
    assert!(has_warning(&d, 2, "относительным"));
}

#[test]
fn a_second_file_or_no_path_is_an_error_at_its_line() {
    let d = fail("global\n\x20   stats-file /a\n\x20   stats-file /b\n");
    assert!(has_error(&d, 3, "задан дважды"));
    let d = fail("global\n\x20   stats-file\n");
    assert!(has_error(&d, 2, "нужен один путь"));
}

#[test]
fn without_it_the_output_has_no_file() {
    let (cfg, _) = ok(&format!("global\n\x20   maxconn 100\n{BACKEND}"));
    assert!(cfg.stats_file.is_none());
}
