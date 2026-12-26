//! Which writer, tag and layout each site and TCP listener gets (`Config::log_routes`).

use uniproxy_config::from_yaml;
use uniproxy_config::log_routes::{LogRoutes, WriterSpec};
use uniproxy_config::model::*;

fn routes(src: &str) -> LogRoutes {
    match from_yaml(src, "config.yaml") {
        Ok(c) => c.log_routes().expect("fits"),
        Err(list) => panic!("{}", list.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("\n")),
    }
}

/// The writer that writes the lines of site `i`.
fn writer_of_site(r: &LogRoutes, i: usize) -> &WriterSpec {
    let handle = r.sites[i].as_ref().expect("the site has a route").handle;
    &r.writers[r.handles[handle].writer]
}

const SITE: &str = "sites:\n  a.com:\n    to: a:1\n";

#[test]
fn sites_with_nothing_of_their_own_share_the_global_writer() {
    let r = routes(&format!("log:\n  access: stdout\n{SITE}  b.com:\n    to: b:1\n"));
    assert_eq!(r.writers.len(), 1);
    assert!(r.writers[0].access);
    assert_eq!(r.handles.len(), 1);
    assert_eq!(r.sites[0].as_ref().map(|x| x.handle), Some(0));
    assert_eq!(r.sites[1].as_ref().map(|x| x.handle), Some(0));
    assert_eq!(r.global.as_ref().map(|x| x.handle), Some(0));
}

#[test]
fn no_log_writes_nothing_for_the_site() {
    let r = routes("log:\n  access: stdout\n  targets: [\"udp@10.0.0.5:514 local0 info\"]\nsites:\n  a.com:\n    to: a:1\n    log: off\n");
    assert_eq!(r.sites, vec![None]);
}

#[test]
fn own_targets_without_global_replace_the_global_writer() {
    let r = routes("log:\n  access: stdout\n  targets: [\"udp@10.0.0.5:514 local0 info\"]\nsites:\n  a.com:\n    to: a:1\n    log:\n      targets: [\"udp@10.0.0.6:514 local1 info\"]\n");
    assert_eq!(r.writers.len(), 2);
    let own = writer_of_site(&r, 0);
    assert!(!own.access);
    assert_eq!(own.targets.iter().map(|t| t.text.as_str()).collect::<Vec<_>>(), ["udp@10.0.0.6:514 local1 info"]);
    assert_eq!(r.writers[0].targets[0].text, "udp@10.0.0.5:514 local0 info");
}

#[test]
fn global_with_own_targets_keeps_both() {
    let r = routes("log:\n  access: stdout\n  targets: [\"udp@10.0.0.5:514 local0 info\"]\nsites:\n  a.com:\n    to: a:1\n    log:\n      global: true\n      targets: [\"unix:/dev/log local1\"]\n");
    let w = writer_of_site(&r, 0);
    assert!(w.access);
    assert_eq!(w.targets.iter().map(|t| t.text.as_str()).collect::<Vec<_>>(), ["udp@10.0.0.5:514 local0 info", "unix:/dev/log local1"]);
}

#[test]
fn sites_with_the_same_own_targets_share_one_writer_and_one_handle() {
    let own = "      targets: [\"unix:/dev/log local1\"]\n";
    let r = routes(&format!("log:\n  access: off\nsites:\n  a.com:\n    to: a:1\n    log:\n{own}  b.com:\n    to: b:1\n    log:\n{own}"));
    assert_eq!(r.writers.len(), 1);
    assert_eq!(r.handles.len(), 1);
    assert_eq!(r.sites[0].as_ref().unwrap().handle, r.sites[1].as_ref().unwrap().handle);
}

#[test]
fn sites_with_other_tags_share_the_writer_but_not_the_handle() {
    let r = routes(&format!("log:\n  access: stdout\n{SITE}    log:\n      tag: api\n  b.com:\n    to: b:1\n    log:\n      tag: web\n"));
    assert_eq!(r.writers.len(), 1, "one writer thread serves every tag");
    assert_eq!(r.handles.len(), 3);
    assert_eq!(r.handles[r.sites[0].as_ref().unwrap().handle].tag, "api");
    assert_eq!(r.handles[r.sites[1].as_ref().unwrap().handle].tag, "web");
    assert_eq!(r.handles[0].tag, "uniproxy");
}

#[test]
fn a_tag_alone_keeps_the_outputs_of_the_global_writer() {
    let r = routes(&format!("log:\n  access: stdout\n  tag: edge\n{SITE}    log:\n      tag: api\n"));
    assert_eq!(r.writers.len(), 1);
    assert!(r.writers[0].access);
    assert_eq!(r.handles[r.sites[0].as_ref().unwrap().handle].tag, "api");
    assert_eq!(r.handles[0].tag, "edge");
}

#[test]
fn a_format_alone_keeps_the_handle_and_changes_the_layout() {
    let r = routes(&format!("log:\n  access: stdout\n{SITE}    log:\n      format: json\n"));
    assert_eq!(r.handles.len(), 1);
    let route = r.sites[0].as_ref().unwrap();
    assert_eq!(route.handle, 0);
    assert_eq!(route.format, LogFormat::Json);
}

#[test]
fn own_targets_without_any_global_output_still_log() {
    let r = routes(&format!("log:\n  access: off\n{SITE}    log:\n      targets: [\"unix:/dev/log local1\"]\n"));
    assert_eq!(r.handles.len(), 1);
    assert!(r.global.is_none());
    assert_eq!(r.sites[0].as_ref().unwrap().handle, 0);
}

#[test]
fn a_site_inheriting_from_nothing_gets_no_route() {
    let r = routes(&format!("log:\n  access: off\n{SITE}"));
    assert!(r.handles.is_empty());
    assert_eq!(r.sites, vec![None]);
    assert!(r.global.is_none());
}

#[test]
fn tcp_listener_log_false_and_off_turn_the_listener_off() {
    let tcp = "tcp:\n  - listen: \":5432\"\n    to: [\"10.0.5.1:5432\"]\n    log: ";
    let r = routes(&format!("log:\n  access: stdout\n{tcp}false\n"));
    assert_eq!(r.tcp, vec![None]);
    let r = routes(&format!("log:\n  access: stdout\n{tcp}off\n"));
    assert_eq!(r.tcp, vec![None]);
}

#[test]
fn tcp_listener_with_a_block_uses_its_own_tcp_layout() {
    let r = routes("log:\n  access: stdout\ntcp:\n  - listen: \":5432\"\n    to: [\"10.0.5.1:5432\"]\n    log:\n      format: httplog\n");
    let route = r.tcp[0].as_ref().unwrap();
    assert_eq!(route.format, LogFormat::Haproxy("tcplog".into()));
}

#[test]
fn more_than_the_handle_limit_is_refused_with_the_reason() {
    let mut src = String::from("log:\n  access: stdout\nsites:\n");
    for i in 0..33 {
        src.push_str(&format!("  s{i}.com:\n    to: a:1\n    log:\n      tag: t{i}\n"));
    }
    let c = from_yaml(&src, "config.yaml").expect("valid");
    let err = c.log_routes().unwrap_err();
    assert!(err.contains("больше 32 разных журналов"), "{err}");
}

#[test]
fn tcp_listener_keeps_a_custom_log_format_as_written() {
    let r = routes("log:\n  access: stdout\ntcp:\n  - listen: \":5432\"\n    to: [\"10.0.5.1:5432\"]\n    log:\n      format: \"%ci %B\"\n");
    assert_eq!(r.tcp[0].as_ref().unwrap().format, LogFormat::Haproxy("%ci %B".into()));
}

#[test]
fn fields_of_a_site_come_to_those_of_all() {
    let load = |log: &str, site: &str| uniproxy_config::from_yaml(&format!("log: {{ {log} }}\nsites:\n  a.test:\n    to: 1.2.3.4:80\n{site}  b.test:\n    to: 1.2.3.4:80\n"), "t.yaml");
    let names = |log: &str, site: &str| {
        let config = load(log, site).unwrap_or_else(|e| panic!("{log} {site}: {e:?}"));
        let routes = config.log_routes().unwrap();
        routes.sites.iter().map(|r| r.as_ref().unwrap().fields.iter().map(|(name, text)| format!("{name}={}", text.text)).collect::<Vec<_>>().join(" ")).collect::<Vec<_>>()
    };
    assert_eq!(names("format: json, fields: { a: \"%[src]\", b: x }", "    log: { fields: { b: y, c: \"%ST\" } }\n"), ["a=%[src] b=y c=%ST", "a=%[src] b=x"]);
    assert_eq!(names("fields: { a: x }", "    log: { format: json }\n"), ["a=x", "a=x"]);
    for (log, site, message) in [
        ("fields: { a: x }", "", "ни одна строка"),
        ("format: json", "    log: { format: default, fields: { a: x } }\n", "ни одна строка"),
        ("format: json, fields: { status: x }", "", "уже есть"),
        ("format: json, fields: { \"a b\": x }", "", "fields: имя"),
        ("format: json, fields: { a: [x] }", "", "ожидалась строка"),
    ] {
        let errors = load(log, site).unwrap_err();
        assert!(errors.iter().any(|e| e.to_string().contains(message)), "{log} {site}: {errors:?}");
    }
    // The fields of a line and those that nobody may take are the same.
    for name in uniproxy_log_fields() {
        assert!(load(&format!("format: json, fields: {{ {name}: x }}"), "").is_err(), "{name}");
    }
}

fn uniproxy_log_fields() -> [&'static str; 14] {
    ["ts", "client", "frontend", "backend", "server", "method", "path", "status", "bytes_in", "bytes_out", "datagrams_in", "datagrams_out", "duration_us", "termination"]
}
