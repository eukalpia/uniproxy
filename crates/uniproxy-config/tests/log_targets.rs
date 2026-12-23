//! `log.targets` (syslog directives) and `log.tag`: parsing, defaults and positioned errors.

use uniproxy_config::from_yaml;
use uniproxy_config::model::*;

fn load(src: &str) -> Config {
    match from_yaml(src, "config.yaml") {
        Ok(c) => c,
        Err(list) => {
            let lines: Vec<String> = list.iter().map(|e| e.to_string()).collect();
            panic!("expected Ok, got errors:\n{}", lines.join("\n"));
        }
    }
}

fn errs(src: &str) -> Vec<String> {
    match from_yaml(src, "config.yaml") {
        Ok(_) => Vec::new(),
        Err(list) => list.iter().map(|e| e.to_string()).collect(),
    }
}

const SITE: &str = "sites:\n  a.com:\n    to: a:1\n";

const HINT: &str =
    "как директива log в HAProxy без слова log, например \"udp@10.0.0.5:514 local0 info\"";

#[test]
fn targets_are_kept_in_order_as_written() {
    let c = load(&format!(
        "log:\n  targets:\n    - \"udp@127.0.0.1:514 local0 info\"\n    - \"tcp@127.0.0.1:601 format rfc5424 local1\"\n    - \"unix:/dev/log local0\"\n{SITE}"
    ));
    let texts: Vec<&str> = c.log.targets.iter().map(|t| t.text.as_str()).collect();
    assert_eq!(
        texts,
        vec![
            "udp@127.0.0.1:514 local0 info",
            "tcp@127.0.0.1:601 format rfc5424 local1",
            "unix:/dev/log local0",
        ]
    );
    // The position of each target is kept for later messages.
    assert_eq!(
        (
            c.log.targets[0].file.as_str(),
            c.log.targets[0].line,
            c.log.targets[0].col
        ),
        ("config.yaml", 3, 7)
    );
    assert_eq!(c.log.targets[2].line, 5);
}

#[test]
fn no_targets_and_default_tag_when_absent() {
    let c = load(SITE);
    assert!(c.log.targets.is_empty());
    assert_eq!(c.log.tag, "uniproxy");
}

#[test]
fn tag_can_be_set() {
    let c = load(&format!(
        "log: {{ tag: edge-1, targets: [\"udp@127.0.0.1:514 local0\"] }}\n{SITE}"
    ));
    assert_eq!(c.log.tag, "edge-1");
}

#[test]
fn bad_facility_is_reported_at_the_target_position() {
    let src = format!("log:\n  targets:\n    - \"udp@127.0.0.1:514 local9 info\"\n{SITE}");
    assert_eq!(
        errs(&src),
        vec![format!(
            "config.yaml:3:7: неверная директива log: unknown log facility 'local9' — {HINT}"
        )]
    );
}

#[test]
fn every_bad_target_is_reported() {
    let src = format!(
        "log:\n  targets:\n    - \"udp@127.0.0.1:514 nosuch\"\n    - \"tcp@127.0.0.1:601 format yaml local1\"\n{SITE}"
    );
    let e = errs(&src);
    assert_eq!(e.len(), 2, "{e:?}");
    assert!(
        e[0].starts_with("config.yaml:3:7: неверная директива log:"),
        "{e:?}"
    );
    assert!(
        e[1].starts_with("config.yaml:4:7: неверная директива log: unknown log format 'yaml'"),
        "{e:?}"
    );
}

#[test]
fn ring_target_must_name_a_declared_ring() {
    let src = format!("log:\n  targets:\n    - \"ring@events local0\"\n{SITE}");
    assert_eq!(errs(&src), vec!["config.yaml:3:7: буфер ring \"events\" не объявлен — объявите его в блоке rings".to_string()]);
}

#[test]
fn ring_target_of_a_declared_ring_is_kept() {
    let src = format!("rings:\n  events:\n    size: 1k\nlog:\n  targets:\n    - \"ring@events local0\"\n{SITE}");
    let c = load(&src);
    assert_eq!(c.log.targets[0].text, "ring@events local0");
}

#[test]
fn targets_must_be_a_list() {
    let src = format!("log:\n  targets: \"udp@127.0.0.1:514 local0\"\n{SITE}");
    let e = errs(&src);
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(
        e[0].starts_with("config.yaml:2:12: ожидался список"),
        "{e:?}"
    );
}

#[test]
fn invalid_tag_is_rejected_with_position() {
    let src = format!("log: {{ tag: \"bad tag\" }}\n{SITE}");
    assert_eq!(
        errs(&src),
        vec!["config.yaml:1:13: недопустимый тег журнала \"bad tag\" — допустимы буквы, цифры, _ . - (до 32 знаков)".to_string()]
    );
}

#[test]
fn unknown_log_key_suggests_targets() {
    let src = format!("log:\n  target: [\"udp@127.0.0.1:514 local0\"]\n{SITE}");
    assert_eq!(
        errs(&src),
        vec!["config.yaml:2:3: неизвестный ключ \"target\" — может быть, \"targets\"?".to_string()]
    );
}

#[test]
fn send_hostname_defaults_to_run_node_or_system_and_takes_off_or_a_name() {
    assert_eq!(load(&format!("log:\n  access: off\n{SITE}")).log.send_hostname, SendHostname::Default);
    assert_eq!(load(&format!("log:\n  send_hostname: off\n{SITE}")).log.send_hostname, SendHostname::Off);
    assert_eq!(
        load(&format!("log:\n  send_hostname: edge-7.lan\n{SITE}")).log.send_hostname,
        SendHostname::Name("edge-7.lan".into())
    );
}

#[test]
fn send_hostname_with_a_space_or_control_byte_is_an_error() {
    let e = errs(&format!("log:\n  send_hostname: \"a b\"\n{SITE}"));
    assert!(e.iter().any(|m| m.contains("недопустимое имя узла")), "{e:?}");
}

#[test]
fn format_sd_is_kept_and_must_start_with_a_bracket() {
    let line = "log:\n  format_sd: \"[ex@1 bytes=\\\"%B\\\"]\"\n";
    let c = load(&format!("{line}  targets: [\"udp@127.0.0.1:514 format rfc5424 local0\"]\n{SITE}"));
    assert_eq!(c.log.format_sd.as_deref(), Some("[ex@1 bytes=\"%B\"]"));
    let e = errs(&format!("log:\n  format_sd: \"ex@1 k=%B\"\n{SITE}"));
    assert!(e.iter().any(|m| m.contains("format_sd должен начинаться с [")), "{e:?}");
    // It would do nothing.
    for targets in ["", "  targets: [\"udp@127.0.0.1:514 local0\"]\n"] {
        let e = errs(&format!("{line}{targets}{SITE}"));
        assert!(e.iter().any(|m| m.contains("2:14: format_sd ни на что не влияет")), "{e:?}");
    }
}

#[test]
fn format_sd_with_a_control_byte_is_an_error() {
    let e = errs(&format!("log:\n  format_sd: \"[ex@1 k=%B\\n]\"\n{SITE}"));
    assert!(e.iter().any(|m| m.contains("управляющих")), "{e:?}");
}
