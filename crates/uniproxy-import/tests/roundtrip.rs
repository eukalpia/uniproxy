//! Выданный YAML с враждебными строками правил перечитывается `from_yaml` и содержит их точно.

use crate::common;

use common::*;

fn texts(v: &[uniproxy_config::model::RuleText]) -> Vec<&str> {
    v.iter().map(|r| r.text.as_str()).collect()
}

fn one_rule(rule_line: &str) -> String {
    format!(
        "frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        {rule_line}\
        \x20   acl h hdr(host) -i a.example.com\n\
        \x20   use_backend app if h\n\
backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n"
    )
}

#[test]
fn hostile_rule_text_survives_yaml_quoting_exactly() {
    // HAProxy: одинарные кавычки буквальны; в YAML кавычки, обратный слеш и # должны экранироваться.
    let src = one_rule(
        "    http-request set-header X-Q 'a\"b\\c #d {e} %[src]'\n    http-request deny if { path_beg \"/a#b\" }\n",
    );
    let (cfg, _) = ok(&src);
    let s = site(&cfg, "a.example.com");
    assert_eq!(
        texts(&s.http_request)[0],
        "set-header X-Q 'a\"b\\c #d {e} %[src]'"
    );
    assert_eq!(texts(&s.http_request)[1], "deny if { path_beg \"/a#b\" }");
}

#[test]
fn emitted_yaml_quotes_special_characters() {
    let src = one_rule("    http-request set-header X-Q 'a\"b\\c %[src]'\n");
    let c = conv(&src);
    let yaml = c.yaml.expect("yaml");
    assert!(
        yaml.contains(r#""set-header X-Q 'a\"b\\c %[src]'""#),
        "{yaml}"
    );
}

#[test]
fn unicode_and_colon_in_rule_text_round_trip() {
    let src = one_rule("    http-request set-header X-Title 'Привет: мир'\n");
    let (cfg, _) = ok(&src);
    assert_eq!(
        site(&cfg, "a.example.com").routes[0].headers.set[0].1,
        "Привет: мир"
    );
}
