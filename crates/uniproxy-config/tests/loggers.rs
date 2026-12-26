//! `loggers` sections and `log: { to: [...] }`: a name that is not a section is an error at its line.

use uniproxy_config::from_yaml;
use uniproxy_config::model::*;

fn load(block: &str) -> Result<Config, String> {
    let src = format!("{block}\ntcp:\n  - listen: \":1\"\n    to: [\"a:1\"]\n");
    from_yaml(&src, "t.yaml").map_err(|e| format!("{e:?}"))
}

#[test]
fn loggers_are_named_lists_of_targets_written_like_log_targets() {
    let c = load("loggers:\n  audit:\n    - \"udp@10.0.0.5:514 local0 info\"\n    - \"udp@10.0.0.6:514 local1\"\n  pair:\n    - \"udp@10.0.0.7:514 local2\"\n").unwrap();
    assert_eq!(c.loggers.len(), 2);
    assert_eq!(c.loggers[0].0, "audit");
    assert_eq!(c.loggers[0].1.len(), 2);
    assert_eq!(c.loggers[0].1[1].text, "udp@10.0.0.6:514 local1");
}

#[test]
fn a_logger_list_with_a_bad_target_is_an_error_with_its_place() {
    let err = load("loggers:\n  audit:\n    - \"udp@no/where local0\"\n").unwrap_err();
    assert!(err.contains("audit") || err.contains("udp"), "{err}");
}

#[test]
fn log_to_names_lists_and_the_global_and_site_ones_must_exist() {
    let c = load("loggers:\n  audit:\n    - \"udp@10.0.0.5:514 local0\"\nlog: {to: [audit]}\n").unwrap();
    assert_eq!(c.log.to.iter().map(|t| t.text.as_str()).collect::<Vec<_>>(), ["audit"]);
    let err = load("log: {to: [nope]}\n").unwrap_err();
    assert!(err.contains("nope"), "{err}");
    let err = load("loggers:\n  audit:\n    - \"udp@10.0.0.5:514 local0\"\nlog: {to: [audit]}\nsites:\n  app.test:\n    to: \"127.0.0.1:1\"\n    health: off\n    tls: off\n    log: {to: [missing]}\n").unwrap_err();
    assert!(err.contains("missing"), "{err}");
}

#[test]
fn a_loggers_name_must_be_a_plain_name() {
    let err = load("loggers:\n  \"bad name\":\n    - \"udp@10.0.0.5:514 local0\"\n").unwrap_err();
    assert!(err.contains("bad name"), "{err}");
}
