//! `stats ...` of the proxy sections becomes a route with a statistics page.

use crate::common;
use common::*;

use std::time::Duration;

use uniproxy_config::Config;
use uniproxy_config::model::{Action, Route, Shown, StatsPage, UserPassword};

const APP: &str = "backend app\n    mode http\n    server s1 10.0.0.1:8080\n";

fn listen(lines: &str) -> String {
    format!("listen stats\n    bind :8404\n    mode http\n{lines}")
}

fn web(lines: &str) -> String {
    format!("frontend web\n    bind :80\n    mode http\n{lines}    default_backend app\n{APP}")
}

fn first(cfg: &Config) -> (&Route, &StatsPage) {
    let route = &site(cfg, "*").routes[0];
    let Action::Stats(page) = &route.action else { panic!("{route:?}") };
    (route, page)
}

fn rules(route: &Route) -> Vec<&str> {
    route.http_request.iter().map(|r| r.text.as_str()).collect()
}

#[test]
fn a_section_for_statistics_is_a_site_with_the_page() {
    let src = listen("    stats enable\n    stats uri /\n    stats refresh 10\n    stats show-node\n    stats show-desc Master node\n    stats show-legends\n    stats show-version\n    stats realm Load\\ balancer\n    stats auth admin:AdMiN123\n    stats auth ops:x:y\n    stats admin if TRUE\n");
    let (cfg, d) = ok(&src);
    let (route, p) = first(&cfg);
    assert_eq!((p.uri.as_str(), p.refresh, p.version, p.legends, p.public), ("/", Some(Duration::from_secs(10)), true, true, false));
    assert_eq!((&p.node, &p.description), (&Shown::Own, &Shown::Text("Master node".into())));
    assert_eq!(p.admin.iter().map(|c| c.text.as_str()).collect::<Vec<_>>(), ["if TRUE"]);
    assert_eq!(rules(route), ["auth realm Load\\ balancer unless { http_auth(stats-stats) }"]);
    let users: Vec<_> = cfg.userlists[0].users.iter().map(|u| (u.name.as_str(), u.password.clone())).collect();
    assert_eq!(users, [("admin", UserPassword::Insecure("AdMiN123".into())), ("ops", UserPassword::Insecure("x:y".into()))]);
    // The passwords are told of as those of a userlist are, and not shown.
    assert!(has_warning(&d, 12, "открытым текстом"), "{d:#?}");
    assert!(!format!("{d:?}").contains("AdMiN123"));
    assert_eq!(cfg.listen.http.as_ref().map(|a| a.to_string()).as_deref(), Some(":8404"));
}

#[test]
fn the_defaults_are_those_of_haproxy_and_an_open_page_is_told_of() {
    let (cfg, d) = ok(&listen("    stats enable\n    stats hide-version\n"));
    let (route, p) = first(&cfg);
    assert_eq!((p.uri.as_str(), p.version, p.public), ("/haproxy?stats", false, true));
    assert!(route.http_request.is_empty() && has_warning(&d, 4, "видят все"), "{d:#?}");
    // By itself `hide-version` turns no page on.
    let (cfg, _) = ok(&web("    stats hide-version\n"));
    assert!(matches!(site(&cfg, "*").routes[0].action, Action::Proxy(_)));
}

#[test]
fn on_a_frontend_the_page_comes_before_the_backends_on_every_host() {
    let src = format!(
        "frontend web\n    bind :80\n    mode http\n    http-request deny if {{ src 192.0.2.0/24 }}\n    stats uri /admin?stats\n    stats auth a:b\n    use_backend app if {{ hdr(host) -i a.test }}\n    default_backend app\n{APP}"
    );
    let (cfg, _) = ok(&src);
    for host in ["a.test", "*"] {
        let routes = &site(&cfg, host).routes;
        assert!(matches!(&routes[0].action, Action::Stats(p) if p.uri == "/admin?stats"), "{host}: {routes:#?}");
        assert!(routes.len() == 2 && !matches!(routes[1].action, Action::Stats(_)));
    }
}

#[test]
fn a_backend_has_its_page_where_its_requests_go() {
    let src = "frontend web\n    bind :80\n    mode http\n    use_backend api if { path_beg /api/ }\n    default_backend app\n\
               backend api\n    mode http\n    http-request deny if { src 192.0.2.1 }\n    stats uri /api/stats\n    stats scope .\n    stats auth a:b\n    server x 10.0.0.2:80\n\
               backend app\n    mode http\n    stats enable\n    stats http-request auth unless { src 10.0.0.0/8 }\n    server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    let routes = &site(&cfg, "*").routes;
    assert_eq!(routes.len(), 4, "{routes:#?}");
    let Action::Stats(api) = &routes[0].action else { panic!("{:?}", routes[0]) };
    assert_eq!((api.uri.as_str(), api.scope.as_slice()), ("/api/stats", &["api".to_owned()][..]));
    assert_eq!(routes[0].matcher, routes[1].matcher, "chosen by the same condition");
    // The rules of the backend run before.
    assert_eq!(rules(&routes[0]), ["deny if { src 192.0.2.1 }", "auth realm \"HAProxy Statistics\" unless { http_auth(stats-api) }"]);
    assert_eq!(rules(&routes[2]), ["auth realm \"HAProxy Statistics\" unless { src 10.0.0.0/8 }"]);
    assert!(matches!(&routes[2].action, Action::Stats(p) if !p.public && p.scope.is_empty()));
}

#[test]
fn a_backend_with_nothing_but_the_page_needs_no_servers() {
    let src = "frontend web\n    bind :80\n    mode http\n    acl local src 10.0.0.0/8\n    use_backend page if { path_beg /stats } local\n    default_backend app\n\
               backend page\n    mode http\n    acl boss src 10.0.0.1\n    stats uri /stats\n    stats admin if boss\n\
               backend app\n    mode http\n    server s1 10.0.0.1:8080\n";
    let (cfg, d) = ok(src);
    let (_, p) = first(&cfg);
    assert_eq!((p.uri.as_str(), p.public, p.admin.len()), ("/stats", false, 1));
    assert!(site(&cfg, "*").acls.iter().any(|a| a.name == "boss"), "{:?}", site(&cfg, "*").acls);
    assert!(has_warning(&d, 10, "503"), "{d:#?}");
}

#[test]
fn a_section_forgets_the_defaults_with_its_first_line() {
    let defaults = "defaults\n    mode http\n    stats enable\n    stats uri /all\n    stats auth a:b\n    stats refresh 5s\n";
    let front = |lines: &str| format!("{defaults}frontend web\n    bind :80\n{lines}    default_backend app\n{APP}");
    let (cfg, _) = ok(&front(""));
    let (route, p) = first(&cfg);
    assert_eq!((p.uri.as_str(), p.refresh), ("/all", Some(Duration::from_secs(5))));
    assert_eq!((rules(route), cfg.userlists.len()), (vec!["auth realm \"HAProxy Statistics\" unless { http_auth(stats) }"], 1));
    // The backend has the page as well, but nobody gets there.
    assert_eq!(site(&cfg, "*").routes.len(), 2);
    let (cfg, _) = ok(&front("    stats show-node eu-1\n"));
    let (route, p) = first(&cfg);
    assert_eq!((p.uri.as_str(), p.refresh, route.http_request.len()), ("/haproxy?stats", None, 0));
    assert_eq!(p.node, Shown::Text("eu-1".into()));
}

/// The pages of `defaults` must not make sites that then stand in each other's way.
#[test]
fn a_page_of_defaults_does_not_break_frontends_with_other_hosts() {
    let src = format!(
        "defaults\n    mode http\n    stats enable\n    stats auth a:b\n\
         frontend plain\n    bind :80\n    use_backend app if {{ hdr(host) -i a.test }}\n\
         frontend secure\n    bind :443 ssl crt /etc/a.pem\n    default_backend app\n{APP}"
    );
    let (cfg, d) = ok(&src);
    let all = site(&cfg, "*");
    assert!(matches!(all.routes[0].action, Action::Stats(_)) && all.routes.len() == 2, "{:#?}", all.routes);
    assert!(d.iter().any(|d| d.message.contains("его обслуживает другой фронтенд")), "{d:#?}");
    // A frontend that sends everybody to HTTPS has none to show.
    let (cfg, _) = ok(&src.replace("    use_backend app if { hdr(host) -i a.test }\n", "    http-request redirect scheme https\n"));
    assert_eq!(cfg.sites.len(), 1);
}

#[test]
fn a_page_with_an_address_of_its_own_beside_others_keeps_it() {
    for src in [format!("{}{}", web(""), listen("    stats enable\n")), format!("{}{}", listen("    stats enable\n"), web(""))] {
        let (cfg, _) = ok(&src);
        assert_eq!(cfg.listen.http.as_ref().map(|a| a.to_string()).as_deref(), Some(":80"));
        assert!(site(&cfg, "*").routes.iter().all(|r| !matches!(r.action, Action::Stats(_))));
        let [stats] = cfg.listen.more.as_slice() else { panic!("{:?}", cfg.listen.more) };
        assert_eq!((stats.name.as_str(), stats.address.to_string(), stats.tls), ("stats", ":8404".into(), false));
        let page = cfg.sites.iter().find(|s| s.key() == "*@stats").expect("a site for the page");
        assert!(matches!(&page.routes[..], [Route { action: Action::Stats(_), .. }]), "{page:#?}");
    }
    // Also where the other frontend has nothing but TLS, and takes every host itself.
    let secure = web("").replace("bind :80", "bind :443 ssl crt /etc/a.pem");
    let (cfg, d) = ok(&format!("{secure}{}", listen("    stats enable\n    stats auth a:b\n")));
    assert_eq!((cfg.listen.http.is_none(), cfg.listen.more[0].name.as_str()), (true, "stats"));
    assert!(!d.iter().any(|d| d.message.contains("не переносится")), "{d:#?}");
    // Beside HTTPS it has its place.
    let secure = web("").replace("bind :80", "bind :443 ssl crt /etc/a.pem").replace("default_backend app", "use_backend app if { hdr(host) -i a.test }");
    let (cfg, _) = ok(&format!("{secure}{}", listen("    stats enable\n    stats auth a:b\n")));
    assert!(matches!(site(&cfg, "*").routes[0].action, Action::Stats(_)));
}

#[test]
fn a_scope_names_what_the_sections_are_called_here() {
    let src = "frontend web\n    bind :80\n    mode http\n    stats enable\n    stats auth a:b\n    stats scope .\n    stats scope app\n    stats scope db\n    stats scope nobody\n    default_backend app\n\
               backend app\n    mode http\n    server s1 10.0.0.1:8080\n\
               listen db\n    bind :5432\n    mode tcp\n    server d1 10.0.0.3:5432\n";
    let (cfg, d) = ok(src);
    let (_, p) = first(&cfg);
    assert_eq!(p.scope, ["http", "app", "tcp::5432", "nobody"]);
    assert!(d.iter().any(|d| d.message.contains("stats scope nobody")), "{d:#?}");
}

#[test]
fn the_servers_on_a_page_have_their_names() {
    let names = |cfg: &Config| -> Vec<Option<String>> {
        let of_sites = cfg.sites.iter().flat_map(|s| &s.routes).filter_map(|r| r.action.proxy()).flat_map(|p| &p.backends);
        of_sites.chain(cfg.tcp.iter().flat_map(|t| &t.pool.backends)).map(|b| b.name.clone()).collect()
    };
    let db = "listen db\n    bind :5432\n    mode tcp\n    server d1 10.0.0.3:5432\n";
    let (cfg, _) = ok(&format!("{}{db}", web("    stats enable\n")));
    assert_eq!(names(&cfg), [Some("s1".to_owned()), Some("d1".to_owned())]);
    // Without a page nothing changes.
    let (cfg, _) = ok(&format!("{}{db}", web("")));
    assert_eq!(names(&cfg), [None, None]);
}

#[test]
fn nobody_gets_the_right_to_change_servers_without_a_login() {
    let (cfg, d) = ok(&listen("    stats enable\n    stats admin if TRUE\n"));
    assert!(first(&cfg).1.admin.is_empty() && has_warning(&d, 5, "stats admin без входа"), "{d:#?}");
    let (cfg, _) = ok(&listen("    stats enable\n    stats admin if LOCALHOST\n"));
    assert_eq!(first(&cfg).1.admin.len(), 1);
    // The rules of the section guard its page.
    let (cfg, _) = ok(&listen("    http-request deny unless { src 10.0.0.0/8 }\n    stats enable\n    stats admin if TRUE\n"));
    let p = first(&cfg).1;
    assert_eq!((p.admin.len(), p.public), (1, false));
}

#[test]
fn the_groups_of_the_manual_come_across() {
    let src = "userlist stats-auth\n    group admin users admin\n    user admin insecure-password AdMiN123\n    group readonly users haproxy\n    user haproxy insecure-password haproxy\n\
               listen stats\n    bind :8404\n    mode http\n    stats enable\n    acl AUTH http_auth(stats-auth)\n    acl AUTH_ADMIN http_auth_group(stats-auth) admin\n    stats http-request auth unless AUTH\n    stats admin if AUTH_ADMIN\n";
    let (cfg, _) = ok(src);
    let (route, p) = first(&cfg);
    assert_eq!((rules(route), p.admin[0].text.as_str(), p.public), (vec!["auth realm \"HAProxy Statistics\" unless AUTH"], "if AUTH_ADMIN", false));
    assert_eq!(site(&cfg, "*").acls.len(), 2);
}

#[test]
fn what_does_not_come_across_is_told_with_its_line() {
    let (_, d) = ok(&listen("    stats enable\n    stats show-modules\n"));
    assert!(has_warning(&d, 5, "show-modules"), "{d:#?}");
    let (_, d) = ok(&web("    stats enable\n    redirect prefix /x if { path /y }\n"));
    assert!(has_warning(&d, 5, "redirect"), "{d:#?}");
    let tcp = "listen db\n    bind :5432\n    mode tcp\n    stats enable\n    server d1 10.0.0.3:5432\n";
    assert!(has_warning(&ok(tcp).1, 4, "mode http"));
    for (line, message) in [
        ("stats", "неполная"),
        ("stats reboot", "неизвестная"),
        ("stats uri", "неполная"),
        ("stats uri stats", "путь от /"),
        ("stats auth a", "не переносится"),
        ("stats auth \"a b:c\"", "не переносится"),
        ("stats auth a:b#c", "не переносится"),
        ("stats refresh 5x", "refresh"),
        ("stats admin TRUE", "неполная"),
        ("stats admin if nobody_knows", "stats admin"),
        ("stats http-request auth unless { http_auth(nolist) }", "nolist"),
    ] {
        let line = if line.ends_with("b#c") { "stats auth \"a:b#c\"" } else { line };
        let d = fail(&listen(&format!("    stats enable\n    {line}\n")));
        assert!(has_error(&d, 5, message), "{line}: {d:#?}");
    }
    let d = fail(&listen("    stats auth a:b\n    stats http-request deny\n"));
    assert!(has_error(&d, 5, "что-то одно"), "{d:#?}");
    let d = fail(&format!("defaults\n    mode http\n    stats admin if TRUE\n{}", web("")));
    assert!(has_error(&d, 3, "defaults"), "{d:#?}");
}

/// In HAProxy `allow` ends the rules of the backend, and the page asks for its login after them.
#[test]
fn an_allow_of_the_backend_is_no_way_past_the_login() {
    let of = |rules_of_app: &str, login: &str| {
        let src = format!("frontend web\n    bind :80\n    mode http\n    default_backend app\nbackend app\n    mode http\n    acl known src 10.0.0.0/8\n{rules_of_app}    stats enable\n{login}    stats admin if TRUE\n    server s1 10.0.0.1:8080\n");
        let (cfg, _) = ok(&src);
        let (route, page) = first(&cfg);
        assert_eq!((page.public, page.admin.len()), (false, 1));
        rules(route).into_iter().map(str::to_owned).collect::<Vec<_>>()
    };
    const AUTH: &str = "auth realm \"HAProxy Statistics\" unless { http_auth(stats-app) }";
    let login = "    stats auth a:b\n";
    assert_eq!(of("    http-request deny if { path_beg /x }\n    http-request allow\n", login), ["deny if { path_beg /x }", AUTH]);
    assert_eq!(of("    http-request allow if known\n", login), [AUTH]);
    assert_eq!(
        of("    http-request allow if known || { path /open }\n    http-request set-header X-A 1\n    http-request deny if { path_beg /x } || { path_beg /y }\n", login),
        [
            "set-var(txn.uniproxy.allowed) bool(true) if known || { path /open }",
            "set-header X-A 1 if !{ var(txn.uniproxy.allowed) -m bool }",
            "deny if { path_beg /x } !{ var(txn.uniproxy.allowed) -m bool } || { path_beg /y } !{ var(txn.uniproxy.allowed) -m bool }",
            AUTH
        ]
    );
    // The rules of the page are a list of their own, whose `allow` ends just them.
    assert_eq!(
        of("    http-request allow if known\n", "    stats http-request allow if { src 10.0.0.1 }\n    stats http-request auth unless { src 10.0.0.2 }\n"),
        ["allow if { src 10.0.0.1 }", "auth realm \"HAProxy Statistics\" unless { src 10.0.0.2 }"]
    );
}

/// A `listen` that another frontend sends to has its rules for these clients as well.
#[test]
fn rules_of_a_listen_before_its_page_are_not_forgotten() {
    let src = |rule: &str| {
        format!("listen admin\n    bind :8404\n    mode http\n{rule}    stats enable\n    stats auth a:b\nfrontend web\n    bind :80\n    mode http\n    use_backend admin if {{ path_beg /haproxy }}\n    default_backend app\n{APP}")
    };
    ok(&src(""));
    let d = fail(&src("    http-request deny unless { src 10.0.0.0/8 }\n"));
    assert!(has_error(&d, 4, "listen \"admin\""), "{d:#?}");
}
