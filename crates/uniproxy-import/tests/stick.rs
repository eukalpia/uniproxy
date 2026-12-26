//! `stick` lines of a backend and the `stick-table` they keep clients in.
use crate::common;
use common::*;
use uniproxy_import::Severity;

fn app(backend: &str, servers: &str) -> String {
    format!(
        "frontend web\n\
         \x20   bind :8080\n\
         \x20   mode http\n\
         \x20   acl h hdr(host) -i a.example.com\n\
         \x20   use_backend app if h\n\
         backend app\n\
         \x20   mode http\n\
         {backend}{servers}"
    )
}

const TWO: &str = "    server s1 10.0.0.1:8080\n    server s2 10.0.0.2:8080\n";

#[test]
fn stick_on_without_table_uses_the_backends_own_table() {
    let src = app("    stick-table type ip size 200k expire 30m\n    stick on src\n", TWO);
    let (cfg, _) = ok(&src);
    let t = cfg.stick_tables.iter().find(|t| t.name == "app").expect("the backend's table");
    assert_eq!(t.key_type, "ip");
    assert_eq!(t.size, 200 * 1024);
    assert_eq!(t.expire.as_secs(), 1800);
    assert!(t.store.iter().any(|s| s == "server_id"), "the server is kept: {:?}", t.store);
    let p = only_proxy(&cfg, "a.example.com");
    let texts: Vec<&str> = p.stick.iter().map(|r| r.text.as_str()).collect();
    assert_eq!(texts, ["on src table app"]);
}

#[test]
fn stick_match_and_store_name_another_backends_table() {
    let src = format!(
        "{}backend pop\n    mode http\n    stick-table type ip size 1k expire 10m\n    stick store-request src\n    server p1 10.0.0.9:8080\n",
        app("    stick match src table pop if !LOCALHOST\n", TWO)
    );
    let (cfg, _) = ok(&src);
    let p = only_proxy(&cfg, "a.example.com");
    assert_eq!(p.stick.len(), 1);
    assert_eq!(p.stick[0].text, "match src table pop if !LOCALHOST");
    assert!(cfg.stick_tables.iter().any(|t| t.name == "pop"), "the table of pop is kept");
    assert!(!cfg.stick_tables.iter().any(|t| t.name == "app"), "no table of app is used");
}

#[test]
fn a_stick_line_without_a_table_and_without_stick_table_is_an_error() {
    let src = app("    stick on src\n", TWO);
    let diags = fail(&src);
    assert!(diags.iter().any(|d| d.severity == Severity::Error && d.message.contains("stick")), "{diags:#?}");
}

#[test]
fn a_stick_line_naming_a_missing_table_is_an_error() {
    let src = app("    stick on src table nope\n", TWO);
    let diags = fail(&src);
    assert!(diags.iter().any(|d| d.message.contains("nope")), "{diags:#?}");
}

#[test]
fn a_bad_stick_action_is_an_error() {
    let src = app("    stick-table type ip size 1k\n    stick keep src\n", TWO);
    let diags = fail(&src);
    assert!(diags.iter().any(|d| d.message.contains("keep")), "{diags:#?}");
}

#[test]
fn a_declared_table_is_carried_even_when_no_stick_line_uses_it() {
    let src = app("    stick-table type ip size 1k store conn_cur\n", TWO);
    let (cfg, _) = ok(&src);
    assert_eq!(cfg.stick_tables.len(), 1, "every declared table goes over under its section's name");
    assert_eq!(cfg.stick_tables[0].name, "app");
    assert_eq!(cfg.stick_tables[0].store, ["conn_cur"], "server_id only where a stick line uses it");
}

#[test]
fn nopurge_goes_over() {
    let (cfg, _) = ok(&app("    stick-table type ip size 1k store conn_cur nopurge\n", TWO));
    assert!(cfg.stick_tables[0].nopurge);
    let (cfg, _) = ok(&app("    stick-table type ip size 1k store conn_cur\n", TWO));
    assert!(!cfg.stick_tables[0].nopurge);
}

#[test]
fn the_acls_of_a_condition_come_along_as_they_are_written() {
    let src = app(
        "    acl app path_beg \"/my app\"\n    stick-table type ip size 1k\n    stick on src if app { hdr(x-a) \"b c\" }\n",
        TWO,
    );
    let (cfg, _) = ok(&src);
    let p = only_proxy(&cfg, "a.example.com");
    assert_eq!(p.stick[0].text, "on src table app if app { hdr(x-a) \"b c\" }");
    assert!(cfg.sites[0].acls.iter().any(|a| a.name == "app"), "{:?}", cfg.sites[0].acls);
}

#[test]
fn a_line_that_uniproxy_would_refuse_is_an_error_here() {
    for line in ["stick match scook(SID)", "stick on no_such_fetch", "stick on src if no_such_acl"] {
        let diags = fail(&app(&format!("    stick-table type string size 1k\n    {line}\n"), TWO));
        let errors: Vec<_> = diags.iter().filter(|d| d.severity == Severity::Error).collect();
        assert_eq!(errors.len(), 1, "{line}: {errors:#?}");
    }
}

#[test]
fn a_table_of_type_ipv4_is_one_of_type_ip_and_sizes_count_in_1024() {
    let (cfg, _) = ok(&app("    stick-table type ipv4 size 1m\n    stick on src\n", TWO));
    let t = &cfg.stick_tables[0];
    assert_eq!((t.key_type.as_str(), t.size), ("ip", 1 << 20));
}

/// More entries than a table of UniProxy can have.
#[test]
fn a_table_is_as_large_as_it_can_be() {
    for size in ["1g", "100m"] {
        let (cfg, d) = ok(&app(&format!("    stick-table type ip size {size}\n    stick on src\n"), TWO));
        assert_eq!(cfg.stick_tables[0].size, 100_000_000);
        assert!(has_warning(&d, 8, "size"), "{d:#?}");
    }
    let d = fail(&app("    stick-table type ip4 size 1k\n    stick on src\n", TWO));
    assert!(has_error(&d, 8, "type"), "{d:#?}");
}
