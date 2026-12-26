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

/// One backend may be several routes here, and one frontend several listeners: names go to the first.
#[test]
fn numbers_and_guids_are_given_once() {
    let tcp = "frontend db\n    bind :5432,:5433 guid-prefix db\n    mode tcp\n    guid fe\n    use_backend ro if { src 10.0.0.0/8 }\n    default_backend rw\n\
               frontend again\n    bind :5434\n    mode tcp\n    default_backend rw\n\
               backend ro\n    mode tcp\n    id 5\n    guid ro\n    server s1 10.0.0.1:5432 guid ro-1\n\
               backend rw\n    mode tcp\n    guid rw\n    server s1 10.0.0.2:5432 guid rw-1 id 3\n";
    let (cfg, _) = ok(tcp);
    let guid = |b: &uniproxy_config::model::Backend| b.guid.as_ref().map(|g| g.value.clone());
    assert_eq!(cfg.tcp.iter().map(|l| guid(&l.pool.backends[0])).collect::<Vec<_>>(), [Some("rw-1".into()), None, None]);
    assert_eq!(cfg.tcp[..2].iter().map(|l| guid(&l.routes[0].pool.backends[0])).collect::<Vec<_>>(), [Some("ro-1".into()), None]);
    assert_eq!(cfg.tcp[0].routes[0].ident.id, 5);
    assert_ne!(cfg.tcp[1].routes[0].ident.id, 5);
    assert_eq!(cfg.tcp.iter().map(|l| l.listen_opts.names.guid_prefix.is_some()).collect::<Vec<_>>(), [true, false, false]);
    // Two frontends of HTTP that want different things of one backend.
    let http = web(":8080").replace("server s1 10.0.0.1:8080", "server s1 10.0.0.1:8080 guid s1")
        + "frontend other\n    bind :8081\n    mode http\n    timeout client 5s\n    default_backend app\n";
    let (cfg, _) = ok(&http);
    let guids: Vec<_> = cfg.sites.iter().flat_map(|s| &s.routes).filter_map(|r| r.action.proxy()).map(|p| guid(&p.backends[0])).collect();
    assert_eq!(guids, [Some("s1".to_string()), None]);
}

#[test]
fn a_repeated_number_names_the_earlier_line() {
    let src = web(":8080").replace("    mode http\n", "    mode http\n    id 7\n");
    let d = fail(&src);
    assert!(has_error(&d, 9, "строка 4"), "{d:#?}");
    let d = fail(&web(":8080").replace("server s1 10.0.0.1:8080", "server s1 10.0.0.1:8080 id 2\n    server s2 10.0.0.2:8080 id 2"));
    assert!(has_error(&d, 9, "строка 8"), "{d:#?}");
    // The numbers of binds are those of their frontend, which here is one for both main addresses.
    let (_, d) = ok("frontend a\n    bind :80 id 1\n    mode http\n    default_backend app\nfrontend b\n    bind :443 ssl crt /a.pem id 1\n    mode http\n    default_backend app\nbackend app\n    mode http\n    server s1 10.0.0.1:80\n");
    assert!(has_warning(&d, 6, "bind id 1"), "{d:#?}");
}
