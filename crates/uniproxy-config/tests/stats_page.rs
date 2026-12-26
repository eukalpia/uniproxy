//! `stats` of a route.

use std::time::Duration;

use uniproxy_config::from_yaml;
use uniproxy_config::model::{Action, Config, Shown, StatsPage};

fn site(route: &str) -> String {
    format!("sites:\n  a.test:\n    tls: off\n    acls: {{ office: \"src 10.0.0.0/8\", page: \"path /x\" }}\n    routes:\n      - {route}\n      - {{ to: 1.2.3.4:80 }}\n")
}

fn page(c: &Config) -> &StatsPage {
    let Action::Stats(page) = &c.sites[0].routes[0].action else { panic!("{:?}", c.sites[0].routes[0].action) };
    page
}

fn errors(yaml: &str) -> String {
    from_yaml(yaml, "t.yaml").expect_err(yaml).iter().map(|e| format!("{e}\n")).collect()
}

#[test]
fn it_is_read_with_its_defaults() {
    let c = from_yaml(&site("{ stats: { uri: \"/haproxy?stats\", public: true } }"), "t.yaml").unwrap();
    let p = page(&c);
    assert_eq!((p.uri.as_str(), p.line), ("/haproxy?stats", 6));
    assert_eq!((&p.title, &p.description, &p.node), (&None, &Shown::No, &Shown::No));
    assert!(!p.version && !p.legends && p.refresh.is_none() && p.scope.is_empty() && p.admin.is_empty());
}

#[test]
fn every_setting_is_read() {
    let all = "{ if: office, stats: { uri: /s, title: Edge, description: true, node: eu-1, version: true, refresh: 5s, scope: [api, https], legends: true, admin: [\"if office\", \"unless !office\"] } }";
    let c = from_yaml(&site(all), "t.yaml").unwrap();
    let p = page(&c);
    assert_eq!((p.title.as_deref(), &p.description, &p.node), (Some("Edge"), &Shown::Own, &Shown::Text("eu-1".into())));
    assert_eq!((p.version, p.legends, p.public, p.refresh), (true, true, false, Some(Duration::from_secs(5))));
    assert_eq!((p.scope.as_slice(), p.admin.len()), (&["api".to_owned(), "https".to_owned()][..], 2));
    // A text that looks like a word of YAML is a text in quotes.
    let c = from_yaml(&site("{ stats: { uri: /s, public: true, node: \"true\", description: false } }"), "t.yaml").unwrap();
    assert_eq!((&page(&c).node, &page(&c).description), (&Shown::Text("true".into()), &Shown::No));
}

#[test]
fn a_page_for_everybody_has_to_say_so() {
    let open = errors(&site("{ stats: { uri: /s } }"));
    assert!(open.contains("t.yaml:6:18") && open.contains("открыта всем") && open.contains("public: true"), "{open}");
    // A rule that turns away a few lets everybody else see it, and so does one about something else.
    for rule in ["deny if office", "deny unless page", "set-header x 1", "deny if { path_beg /internal } !office", "deny unless office || { always_true }"] {
        let e = errors(&site(&format!("{{ http_request: [\"{rule}\"], stats: {{ uri: /s }} }}")));
        assert!(e.contains("открыта всем"), "{rule}: {e}");
    }
    for guard in ["http_request: [\"auth unless { http_auth(ops) }\"]", "http_request: [deny unless office]", "if: office", "unless: \"!office\"", "if: \"{ src 127.0.0.1 }\""] {
        from_yaml(&site(&format!("{{ {guard}, stats: {{ uri: /s }} }}")), "t.yaml").unwrap_or_else(|e| panic!("{guard}: {e:?}"));
    }
    // The rules of the site and of the listener count as well, and a certificate that is asked for.
    let guarded = [
        "sites:\n  a.test:\n    tls: off\n    http_request: [\"deny unless { src 10.0.0.0/8 }\"]\n    routes: [{ stats: { uri: /s } }]\n",
        "listen: { http: \":80\", tcp_request: [\"connection reject unless { src 10.0.0.0/8 }\"] }\nsites:\n  a.test:\n    tls: off\n    routes: [{ stats: { uri: /s } }]\n",
        "sites:\n  a.test:\n    client_auth: { ca: ca.pem }\n    routes: [{ stats: { uri: /s } }]\n",
    ];
    for yaml in guarded {
        from_yaml(yaml, "t.yaml").unwrap_or_else(|e| panic!("{yaml}: {e:?}"));
    }
    // A rule of the site or of the listener for something else is none.
    for (yaml, whole, part) in [(guarded[0], "deny unless", "deny if { path_beg /internal } !"), (guarded[1], "connection reject unless", "connection reject if { dst_port 8443 } !")] {
        assert!(errors(&yaml.replace(whole, part).replace("! {", "!{")).contains("открыта всем"), "{yaml}");
    }
    assert!(errors(&guarded[2].replace("ca.pem", "ca.pem, verify: optional")).contains("открыта всем"));
    // Who comes in with an unknown certificate has shown nothing.
    assert!(errors(&guarded[2].replace("ca.pem", "ca.pem, ignore_errors: all")).contains("открыта всем"));
}

#[test]
fn nobody_changes_servers_without_a_login() {
    let e = errors(&site("{ stats: { uri: /s, public: true, admin: [\"if { always_true }\"] } }"));
    assert!(e.contains("admin без входа"), "{e}");
    // One of the conditions is enough to get in.
    let e = errors(&site("{ stats: { uri: /s, public: true, admin: [\"if office\", \"if { path /s }\"] } }"));
    assert!(e.contains("admin без входа"), "{e}");
    for guard in ["stats: { uri: /s, public: true, admin: [\"if office\"] }", "if: office, stats: { uri: /s, admin: [\"if { always_true }\"] }"] {
        from_yaml(&site(&format!("{{ {guard} }}")), "t.yaml").unwrap_or_else(|e| panic!("{guard}: {e:?}"));
    }
}

#[test]
fn what_it_cannot_be_is_an_error() {
    for (route, message) in [
        ("{ stats: { public: true } }", "\"uri\" отсутствует"),
        ("{ stats: { uri: stats, public: true } }", "неверный uri"),
        ("{ stats: { uri: //evil.test, public: true } }", "неверный uri"),
        ("{ stats: { uri: \"/a b\", public: true } }", "неверный uri"),
        ("{ stats: { uri: \"/a\\r\\nx: y\", public: true } }", "неверный uri"),
        ("{ stats: { uri: \"/a\\\"><b>\", public: true } }", "неверный uri"),
        ("{ stats: { uri: /s, public: true, refresh: 10ms } }", "не чаще раза в секунду"),
        ("{ stats: { uri: /s, public: true, title: \"a\\nb\" } }", "одна строка"),
        ("{ stats: { uri: /s, public: true, node: \"\" } }", "одна строка"),
        ("{ stats: { uri: /s, public: true, scope: [] } }", "пуст"),
        ("{ stats: { uri: /s, public: true, scope: [\"a\\nb\"] } }", "неверное имя"),
        ("{ if: office, stats: { uri: /s, admin: [office] } }", "if или unless"),
        ("{ stats: { uri: /s, public: true }, to: 1.2.3.4:80 }", "\"to\" нельзя использовать вместе со stats"),
        ("{ stats: { uri: \"/s?x\", public: true }, path: /t }", "path не нужен"),
        ("{ stats: { uri: /s, public: true }, retries: 2 }", "\"retries\" нельзя"),
    ] {
        let e = errors(&site(route));
        assert!(e.contains(message), "{route}: {e}");
    }
    let named = "sites:\n  a.test:\n    tls: off\n    routes: [{ name: p, stats: { uri: /s, public: true } }, { use_route: p }]\n";
    assert!(errors(named).contains("страница статистики"));
}
