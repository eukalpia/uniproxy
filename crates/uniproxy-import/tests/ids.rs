//! HAProxy `id` and `guid` of proxies, servers and listeners (bind `id`, `name`, `label`,
//! `guid-prefix`): carried over from haproxy.cfg, and their repeats and misuse are errors there.
use crate::common;
use common::*;

fn web(bind: &str) -> String {
    format!(
        "frontend web\n\
         \x20   bind {bind}\n\
         \x20   mode http\n\
         \x20   acl h hdr(host) -i a.example.com\n\
         \x20   use_backend app if h\n\
         backend app\n\
         \x20   mode http\n\
         \x20   server s1 10.0.0.1:8080\n"
    )
}

#[test]
fn bind_names_are_carried_to_the_http_listener() {
    let (cfg, _) = ok(&web(":8080 id 3 name front label Front guid-prefix web"));
    let n = &cfg.listen.http_opts.names;
    assert_eq!(n.id, 3);
    assert_eq!(n.name.as_deref(), Some("front"));
    assert_eq!(n.label.as_deref(), Some("Front"));
    assert_eq!(n.guid.as_ref().map(|g| g.value.as_str()), Some("web-0"));
}

#[test]
fn backend_id_and_guid_go_to_its_route() {
    let src = web(":8080").replace("backend app\n", "backend app\n    id 7\n    guid be-app\n");
    let (cfg, _) = ok(&src);
    let p = only_proxy(&cfg, "a.example.com");
    assert_eq!(p.ident.id, 7);
    assert_eq!(p.ident.guid.as_ref().map(|g| g.value.as_str()), Some("be-app"));
}

#[test]
fn default_server_id_is_an_error_as_in_haproxy() {
    let src = web(":8080").replace("backend app\n", "backend app\n    default-server id 4\n");
    let d = fail(&src);
    assert!(has_error(&d, 7, "not accepted in default-server"), "{d:#?}");
}

#[test]
fn a_guid_repeated_in_haproxy_cfg_names_the_earlier_line() {
    let src = web(":8080").replace("backend app\n", "backend app\n    guid same\n").replace("server s1 10.0.0.1:8080", "server s1 10.0.0.1:8080 guid same");
    let d = fail(&src);
    assert!(d.iter().any(|x| x.message.contains("guid \"same\" уже занят") && x.message.contains("строка 7")), "{d:#?}");
}
