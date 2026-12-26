//! `use_backend` with any condition, one route for each backend, and names that a request gives.

use crate::common;
use common::*;
use uniproxy_config::model::{Action, ByName, Config, Route};

const BACKENDS: &str = "backend app\n    mode http\n    id 77\n    server s1 10.0.0.1:80\nbackend api\n    mode http\n    server s1 10.0.0.2:80\nbackend rest\n    mode http\n    server s1 10.0.0.3:80\n";

fn front(rules: &str) -> String {
    format!("frontend web\n    mode http\n    bind :8080\n    timeout client 30s\n{rules}{BACKENDS}")
}

/// The configuration as it is written, without anything put in its place.
fn written(src: &str) -> Config {
    let c = conv(src);
    let yaml = c.yaml.unwrap_or_else(|| panic!("{:#?}", c.diagnostics));
    uniproxy_config::from_yaml(&yaml, "uniproxy.yaml").unwrap_or_else(|e| panic!("{e:?}\n{yaml}"))
}

fn conditions(cfg: &Config, host: &str) -> Vec<Option<String>> {
    site(cfg, host).routes.iter().map(|r| r.matcher.cond.as_ref().map(|c| c.text.clone())).collect()
}

/// What each route of the site does: `name` has the servers, `-> name` sends its requests there.
fn plan(cfg: &Config, host: &str) -> Vec<String> {
    let what = |r: &Route| match &r.action {
        Action::Use(name) => format!("-> {}", name.text),
        _ => format!("{}{}", r.name.as_ref().map_or("?", |n| &n.name), match r.by_name {
            ByName::No => "",
            ByName::Yes => " +",
            ByName::Only => " only",
        }),
    };
    site(cfg, host).routes.iter().map(what).collect()
}

#[test]
fn a_condition_is_carried_over_with_its_negations_and_its_quotes() {
    let cfg = written(&front(
        "    acl far src 10.0.0.0/8\n    acl old url_param(v) 1\n    use_backend app if far !old\n    use_backend api if { hdr(user-agent) -m sub \"a b\" 'it\\s' } or ! METH_GET\n    use_backend api unless { path /x } || far\n    default_backend rest\n",
    ));
    let conds = conditions(&cfg, "*");
    let some = |s: &str| Some(s.to_string());
    assert_eq!(conds, [some("if far !old"), some("if { hdr(user-agent) -m sub 'a b' 'it\\s' }"), some("if !METH_GET"), some("unless { path /x } || far"), None]);
    assert_eq!(site(&cfg, "*").acls.len(), 2);
}

#[test]
fn the_host_the_path_and_the_method_stay_what_the_route_is_found_by() {
    let cfg = written(&front("    acl shop hdr(host) -i shop.example.com\n    use_backend app if shop { path /cart } !{ src 127.0.0.1 }\n    use_backend api if shop METH_POST\n    default_backend rest\n"));
    let routes = &site(&cfg, "shop.example.com").routes;
    assert_eq!(routes[0].matcher.path, uniproxy_config::model::PathMatch::Exact("/cart".into()));
    assert_eq!(conditions(&cfg, "shop.example.com"), [Some("if !{ src 127.0.0.1 }".to_string()), Some("if METH_POST".to_string()), None]);
    assert_eq!(site(&cfg, "*").routes.len(), 1);
}

#[test]
fn a_condition_that_means_nothing_is_an_error_at_its_line() {
    let d = fail(&front("    use_backend app if nobody_knows_it\n"));
    assert!(has_error(&d, 5, "nobody_knows_it"), "{d:#?}");
    let d = fail(&front("    use_backend app if { no_such_fetch 1 }\n"));
    assert!(has_error(&d, 5, "no_such_fetch"), "{d:#?}");
}

#[test]
fn a_backend_is_one_route_and_the_others_name_it() {
    let cfg = written(&front(
        "    acl a hdr(host) -i a.example.com\n    acl b hdr(host) -i b.example.com\n    use_backend app if a\n    use_backend app if b\n    use_backend api if b { path /v1 }\n    default_backend rest\n",
    ));
    assert_eq!(plan(&cfg, "a.example.com"), ["app", "rest"]);
    assert_eq!(plan(&cfg, "b.example.com"), ["-> app", "api", "-> rest"]);
    assert_eq!(plan(&cfg, "*"), ["-> rest"]);
    assert_eq!(site(&cfg, "a.example.com").routes[0].action.proxy().unwrap().ident.id, 77);
}

#[test]
fn another_frontend_with_other_timeouts_makes_another_route() {
    let two = front("    default_backend app\n") + "frontend other\n    mode http\n    bind :8080\n    timeout client 5s\n    acl a hdr(host) -i a.example.com\n    use_backend app if a\n";
    let cfg = written(&two);
    assert_eq!((plan(&cfg, "*"), plan(&cfg, "a.example.com")), (vec!["app".to_string()], vec!["?".to_string()]));
    let id = |host: &str| site(&cfg, host).routes[0].action.proxy().unwrap().ident.id;
    assert!(id("*") == 77 && id("a.example.com") != 77);
}

#[test]
fn a_name_that_comes_from_the_request_reaches_the_backends_it_can_name() {
    let cfg = written(&front("    http-request set-var(txn.to) path,field(2,/)\n    use_backend ap%[var(txn.to)] if { path_beg /go }\n    use_backend api if { src 10.0.0.1 }\n    default_backend rest\n"));
    // `rest` cannot come out of it. `api` is there for a rule of its own as well.
    assert_eq!(plan(&cfg, "*"), ["-> ap%[var(txn.to)]", "api +", "app only", "rest"]);
    assert_eq!(conditions(&cfg, "*"), [None, Some("if { src 10.0.0.1 }".to_string()), None, None]);
}

#[test]
fn a_map_with_a_default_sends_all_other_hosts_there() {
    let dir = std::env::temp_dir().join(format!("uniproxy-import-map-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("hosts.map"), "a.example.com app\n").unwrap();
    let c = uniproxy_import::convert(&front("    use_backend %[req.hdr(host),lower,map(hosts.map,rest)]\n"), "haproxy.cfg", Some(&dir));
    std::fs::remove_dir_all(&dir).unwrap();
    let cfg = uniproxy_config::from_yaml(&c.yaml.unwrap_or_else(|| panic!("{:#?}", c.diagnostics)), "uniproxy.yaml").unwrap();
    assert_eq!((plan(&cfg, "a.example.com"), plan(&cfg, "*")), (vec!["app".to_string(), "rest".to_string()], vec!["-> rest".to_string()]));
}

/// A backend that only a name from the request finds cannot be without that name.
#[test]
fn a_backend_that_cannot_have_its_name_here_is_an_error() {
    let src = front("    use_backend %[path,field(2,/)]\n    default_backend rest\n");
    let d = fail(&src.replace("backend app\n", "backend app:v1\n"));
    assert!(has_error(&d, 7, "app:v1"), "{d:#?}");
    let host = "    use_backend api if { hdr(host) -i app }\n    use_backend %[req.hdr(host)]\n    default_backend rest\n";
    let d = fail(&front(host));
    assert!(has_error(&d, 8, "не имя сайта"), "{d:#?}");
    let two = src + "frontend other\n    mode http\n    bind :8080\n    timeout client 5s\n    acl a hdr(host) -i a.example.com\n    use_backend %[path,field(2,/)] if a\n";
    let d = fail(&two);
    assert!(d.iter().any(|x| x.message.contains("разные маршруты")), "{d:#?}");
}

#[test]
fn a_format_with_a_variable_at_its_end_names_what_begins_as_it_does() {
    let cfg = written(&front("    use_backend ap%[path,field(2,/)]_%ci\n    use_backend %[path,field(2,/)]pp\n    default_backend rest\n"));
    assert_eq!(plan(&cfg, "*"), ["-> ap%[path,field(2,/)]_%ci", "-> %[path,field(2,/)]pp", "app only", "api only", "rest"]);
}

/// What a backend asks of its site is asked of those that can send requests to it.
#[test]
fn a_site_that_names_no_backend_by_a_format_gets_nothing_of_them() {
    let src = front("    use_backend rest if { hdr(host) -i a.example.com }\n    acl b hdr(host) -i b.example.com\n    use_backend ap%[path,field(2,/)] if b\n")
        .replace("backend app\n    mode http\n", "backend app\n    mode http\n    compression algo gzip\n    compression type text/html\n");
    let cfg = written(&src);
    assert_eq!(plan(&cfg, "a.example.com"), ["rest"]);
    assert!(plan(&cfg, "b.example.com").contains(&"app only".to_string()), "{:?}", plan(&cfg, "b.example.com"));
    assert!(site(&cfg, "a.example.com").compress.is_none() && site(&cfg, "b.example.com").compress.is_some());
}

#[test]
fn a_map_with_a_key_that_is_no_host_is_an_error() {
    let dir = std::env::temp_dir().join(format!("uniproxy-import-badmap-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("hosts.map"), "a_b.example.com app\n").unwrap();
    let c = uniproxy_import::convert(&front("    use_backend %[req.hdr(Host),lower,map(hosts.map,rest)]\n"), "haproxy.cfg", Some(&dir));
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(has_error(&c.diagnostics, 5, "a_b.example.com"), "{:#?}", c.diagnostics);
}
