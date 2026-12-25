//! `http-request do-resolve`: the `resolvers` section it names becomes a `resolvers` block of the
//! output, with its hold valid; a name without a section, or a section without a nameserver, is an
//! error at its line.

use crate::common;
use common::*;
use uniproxy_import::Severity;

const RESOLVERS: &str = "resolvers mydns\n\
                         \x20 nameserver dns1 10.0.0.2\n\
                         \x20 hold valid 5s\n";

fn frontend(rule: &str) -> String {
    format!(
        "frontend web\n\x20 bind :8080\n\x20 mode http\n\x20 http-request {rule}\n\x20 default_backend app\n\
         backend app\n\x20 mode http\n\x20 server s1 127.0.0.1:9\n"
    )
}

#[test]
fn the_section_becomes_a_resolvers_block_with_its_hold_valid() {
    let src = format!("{RESOLVERS}{}", frontend("do-resolve(txn.myip,mydns,ipv4) hdr(Host),host_only"));
    let yaml = yaml_of(&src);
    assert!(yaml.contains("\nresolvers:\n"), "{yaml}");
    let block = yaml.split("\nresolvers:\n").nth(1).unwrap_or("");
    assert!(block.contains("\"mydns\":") && block.contains("10.0.0.2:53"), "{block}");
    assert!(block.contains("valid:"), "hold valid is written: {block}");
    assert!(yaml.contains("do-resolve(txn.myip,mydns,ipv4) hdr(Host),host_only"), "the rule is kept");
}

#[test]
fn a_section_that_no_rule_names_is_not_written() {
    let src = format!("{RESOLVERS}{}", frontend("set-header X-A 1"));
    assert!(!yaml_of(&src).contains("\nresolvers:\n"));
}

#[test]
fn a_rule_naming_a_missing_section_is_an_error_at_its_line() {
    let src = frontend("do-resolve(txn.myip,nosuch,ipv4) hdr(Host),host_only");
    let d = diags_of(&src);
    assert!(has_error(&d, 4, "resolvers \"nosuch\" не найден"), "{d:?}");
}

#[test]
fn a_section_without_a_nameserver_is_an_error() {
    let src = format!("resolvers mydns\n\x20 hold valid 5s\n{}", frontend("do-resolve(txn.myip,mydns,ipv4) hdr(Host),host_only"));
    let d = diags_of(&src);
    assert!(d.iter().any(|x| x.severity == Severity::Error && x.message.contains("do-resolve спрашивает только nameserver")), "{d:?}");
}

fn yaml_of(src: &str) -> String {
    let _ = ok(src);
    conv(src).yaml.expect("без ошибок YAML должен быть")
}

fn diags_of(src: &str) -> Vec<uniproxy_import::Diagnostic> {
    conv(src).diagnostics
}
