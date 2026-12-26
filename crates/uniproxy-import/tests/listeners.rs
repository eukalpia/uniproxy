//! Frontends with addresses of their own: `listen.more`, with their own sites, rules and limits.

use crate::common::*;

use uniproxy_config::model::{Action, Config, MoreListen, TlsMode};

const APP: &str = "backend app\n    mode http\n    server s1 10.0.0.1:8080\n";

fn front(name: &str, binds: &[&str], lines: &str) -> String {
    let binds: String = binds.iter().map(|b| format!("    bind {b}\n")).collect();
    format!("frontend {name}\n    mode http\n{binds}{lines}    default_backend app\n")
}

fn all(fronts: &[String]) -> String {
    fronts.concat() + APP
}

fn keys(cfg: &Config) -> Vec<String> {
    cfg.sites.iter().map(|s| s.key().into_owned()).collect()
}

fn addrs(l: &MoreListen) -> String {
    l.opts.all(&l.address).map(|a| a.to_string()).collect::<Vec<_>>().join(" ")
}

/// Each of `listen.more` as `name address`, with `tls` if it has it.
fn more(cfg: &Config) -> Vec<String> {
    cfg.listen.more.iter().map(|l| format!("{} {}{}", l.name, addrs(l), if l.tls { " tls" } else { "" })).collect()
}

fn main(cfg: &Config) -> (Option<String>, Option<String>) {
    let text = |first: &Option<uniproxy_config::model::Address>, o: &uniproxy_config::model::ListenOptions| {
        first.as_ref().map(|a| o.all(a).map(|a| a.to_string()).collect::<Vec<_>>().join(" "))
    };
    let l = &cfg.listen;
    (text(&l.http, &l.http_opts), text(&l.https, &l.https_opts))
}

fn some(a: &str) -> Option<String> {
    Some(a.to_owned())
}

#[test]
fn every_port_has_the_sites_of_its_own_frontend() {
    let src = all(&[
        front("web", &[":80", ":443 ssl crt /etc/a.pem"], "    http-request deny if { path_beg /admin }\n"),
        front("internal", &["10.0.0.5:8080"], "    maxconn 50\n    rate-limit sessions 7\n    http-request deny if { path_beg /public }\n"),
        "listen stats\n    mode http\n    bind :8404\n    stats enable\n    stats auth a:b\n".into(),
        "listen api\n    mode http\n    bind :9000 accept-proxy name in\n    server a1 10.0.0.9:80\n".into(),
    ]);
    let (cfg, d) = ok(&src);
    assert_eq!(main(&cfg), (some(":80"), some(":443")));
    assert_eq!(more(&cfg), ["internal 10.0.0.5:8080", "stats :8404", "api :9000"]);
    assert_eq!(keys(&cfg), ["*", "*@internal", "*@stats", "*@api"]);
    let rules: Vec<Vec<&str>> = cfg.sites.iter().map(|s| s.http_request.iter().map(|r| r.text.as_str()).collect()).collect();
    assert_eq!(rules, [vec!["deny if { path_beg /admin }"], vec!["deny if { path_beg /public }"], vec![], vec![]]);
    let [internal, _, api] = cfg.listen.more.as_slice() else { panic!() };
    assert_eq!((internal.opts.max_connections, internal.opts.max_connections_per_second), (Some(50), Some(7)));
    assert_eq!((api.opts.proxy_protocol.is_on(), api.opts.names.name.as_deref()), (true, Some("in")));
    assert_eq!((cfg.listen.http_opts.max_connections, cfg.listen.http_opts.proxy_protocol.is_on()), (None, false));
    // One backend is one pool, whoever sends to it.
    let yaml = conv(&src).yaml.unwrap();
    assert_eq!((yaml.matches("10.0.0.1:8080").count(), yaml.matches("use_route: \"app\"").count()), (1, 1), "{yaml}");
    assert!(!d.iter().any(|d| d.message.contains("не переносится")), "{d:#?}");
}

/// Port 80 answers the authorities, port 443 is where browsers go: they are the main ones wherever they
/// stand in the file.
#[test]
fn the_usual_ports_are_the_main_ones() {
    let tls = |port: u16| format!(":{port} ssl crt /etc/{port}.pem");
    let src = all(&[front("a", &[":8080"], ""), front("b", &[&tls(8443)], ""), front("c", &[&tls(443)], ""), front("d", &[":80"], "    http-request redirect scheme https\n")]);
    let (cfg, _) = ok(&src);
    assert_eq!((main(&cfg), more(&cfg)), ((None, some(":443")), vec!["a :8080".into(), "b :8443 tls".into(), "d :80".into()]), "c and d want different things of every host");
    let (cfg, _) = ok(&src.replace("    http-request redirect scheme https\n    default_backend app\n", "    http-request redirect scheme https\n"));
    assert_eq!((main(&cfg), more(&cfg)), ((some(":80"), some(":443")), vec!["a :8080".into(), "b :8443 tls".into()]));
    assert_eq!(keys(&cfg), ["*", "*@a", "*@b"]);
    // Without them the first of each kind.
    let (cfg, _) = ok(&all(&[front("a", &[":8080"], ""), front("b", &[":8081"], "")]));
    assert_eq!((main(&cfg), more(&cfg)), ((some(":8080"), None), vec!["b :8081".into()]));
}

#[test]
fn several_binds_are_one_listener() {
    let (cfg, _) = ok(&all(&[front("web", &[":80", "127.0.0.1:8080", "/run/web.sock"], ""), front("in", &["10.0.0.5:81,10.0.0.6:81"], "    maxconn 9\n")]));
    assert_eq!((main(&cfg).0, more(&cfg)), (some(":80 127.0.0.1:8080 unix:/run/web.sock"), vec!["in 10.0.0.5:81 10.0.0.6:81".into()]));
    assert_eq!(cfg.listen.more[0].opts.max_connections, Some(9));
    assert_eq!(keys(&cfg), ["*", "*@in"]);
    // Both families of one port are one address here, and what lies within it needs none.
    for binds in [&[":80", "[::]:80"][..], &["0.0.0.0:80", "[::]:80 v6only"], &["[::]:80 v4v6", "*:80"], &[":80", "10.0.0.1:80", ":80"]] {
        let (cfg, _) = ok(&all(&[front("web", binds, "")]));
        assert_eq!(main(&cfg).0, some(":80"), "{binds:?}");
        assert!(!cfg.listen.http_opts.v6only && !cfg.listen.http_opts.v4v6);
    }
    let (cfg, d) = ok(&all(&[front("web", &[":80 name one", ":81 name two"], "")]));
    assert_eq!(cfg.listen.http_opts.names.name.as_deref(), Some("one"));
    assert!(has_warning(&d, 4, "name"), "{d:#?}");
    let d = fail(&all(&[front("web", &[":80", ":81 accept-proxy"], "")]));
    assert!(has_error(&d, 4, "параметры сокета"), "{d:#?}");
}

#[test]
fn frontends_share_all_their_addresses_or_none() {
    let one = |host: &str| format!("    use_backend app if {{ hdr(host) -i {host} }}\n");
    let of = |name: &str, binds: &[&str], host: &str| front(name, binds, &one(host)).replace("    default_backend app\n", "");
    let (cfg, _) = ok(&all(&[of("x", &[":80"], "x.test"), of("a", &[":81", ":82"], "a.test"), of("b", &[":82", ":81"], "b.test")]));
    assert_eq!((more(&cfg), keys(&cfg)), (vec!["a :81 :82".into()], vec!["x.test".into(), "a.test@a".into(), "b.test@a".into()]));
    let d = fail(&all(&[of("a", &[":81", ":82"], "a.test"), of("b", &[":82"], "b.test")]));
    assert!(has_error(&d, 8, "адрес :82"), "{d:#?}");
    // Two of one further address that disagree about a host.
    let d = fail(&all(&[of("x", &[":80"], "x.test"), of("a", &[":81"], "a.test"), of("b", &[":81"], "a.test").replace("use_backend", "http-request deny\n    use_backend")]));
    assert!(d.iter().any(|d| d.message.contains("a.test уже обслуживается")), "{d:#?}");
}

/// A frontend on port 80 and one with TLS that want different things of the same host: each keeps its own.
#[test]
fn a_pair_that_disagrees_is_taken_apart() {
    let plain = front("in-clear", &[":80"], "    http-request deny if { path /x }\n");
    let (cfg, _) = ok(&all(&[plain.clone(), front("secure", &[":443 ssl crt /etc/a.pem"], "")]));
    assert_eq!((main(&cfg), more(&cfg), keys(&cfg)), ((None, some(":443")), vec!["in-clear :80".into()], vec!["*".into(), "*@in-clear".into()]));
    assert!(cfg.sites[0].http_request.is_empty() && cfg.sites[1].http_request.len() == 1);
    // An authority asks for the names on port 80, so that one stays.
    let set = front("secure", &[":443 ssl crt /etc/certs/"], "    use_backend app if { hdr(host) -i a.example.org }\n");
    let (cfg, _) = ok(&all(&[plain.clone(), set]));
    assert_eq!((main(&cfg), more(&cfg)), ((some(":80"), None), vec!["secure :443 tls".into()]));
    assert_eq!(keys(&cfg), ["*", "a.example.org@secure", "*@secure"]);
    // The lines of crt-list and HTTP/3 are at the main address only, so that one stays then.
    for tls in [&[":443 ssl crt-list /etc/list.txt"][..], &[":443 ssl crt /etc/a.pem", "quic4@:443 ssl crt /etc/a.pem alpn h3"]] {
        let (cfg, _) = ok(&all(&[plain.clone(), front("secure", tls, "")]));
        assert_eq!((main(&cfg), more(&cfg)), ((None, some(":443")), vec!["in-clear :80".into()]), "{tls:?}");
    }
}

#[test]
fn what_only_the_main_address_has_is_refused_at_another() {
    let main = front("web", &[":443 ssl crt-list /etc/list.txt"], "");
    let d = fail(&all(&[main.clone(), front("b", &[":8443 ssl crt-list /etc/list.txt"], "")]));
    assert!(has_error(&d, 7, "crt-list"), "{d:#?}");
    let d = fail(&all(&[main, front("b", &[":8443 ssl crt /etc/a.pem", "quic4@:8443 ssl crt /etc/a.pem alpn h3"], "")]));
    assert!(has_error(&d, 8, "HTTP/3"), "{d:#?}");
}

#[test]
fn a_frontend_of_both_kinds_has_two_names_and_names_are_plain() {
    let both = |name: &str, plain: &str, tls: &str| front(name, &[plain, &format!("{tls} ssl crt /etc/a.pem verify required ca-file /etc/ca.pem")], "");
    let (cfg, _) = ok(&all(&[front("web", &[":80", ":443 ssl crt /etc/w.pem"], ""), both("admin:1", ":8080", ":8443"), front("https", &[":8444 ssl crt /etc/a.pem"], ""), front("http", &["/run/x.sock"], "")]));
    assert_eq!(more(&cfg), ["admin-1 :8080", "admin-1-tls :8443 tls", "https-8444 :8444 tls", "http-2 unix:/run/x.sock"]);
    let [_, plain, tls, ..] = cfg.sites.as_slice() else { panic!() };
    assert_eq!((plain.key(), &plain.tls, &plain.client_auth), ("*@admin-1".into(), &TlsMode::Off, &None));
    assert!(tls.key() == "*@admin-1-tls" && matches!(tls.tls, TlsMode::Manual { .. }) && tls.client_auth.is_some());
}

#[test]
fn rules_before_the_first_request_stay_with_their_address() {
    let reject = |net: &str| format!("    acl bad src {net}\n    tcp-request connection reject if bad\n");
    let (cfg, _) = ok(&all(&[front("web", &[":80"], &reject("192.0.2.0/24")), front("in", &[":81"], &reject("198.51.100.0/24")), front("free", &[":82"], "")]));
    let of = |rules: &[uniproxy_config::model::RuleText], acls: &[uniproxy_config::model::NamedText]| {
        (rules.iter().map(|r| r.text.clone()).collect::<Vec<_>>(), acls.iter().map(|a| a.body.text.clone()).collect::<Vec<_>>())
    };
    let one = |net: &str| (vec!["connection reject if bad".to_owned()], vec![format!("src {net}")]);
    assert_eq!(of(&cfg.listen.tcp_request, &cfg.listen.acls), one("192.0.2.0/24"));
    let l = &cfg.listen.more;
    assert_eq!((of(&l[0].tcp_request, &l[0].acls), of(&l[1].tcp_request, &l[1].acls)), (one("198.51.100.0/24"), (vec![], vec![])));
}

#[test]
fn a_frontend_that_only_redirects_does_so_on_its_own_port() {
    let away = "frontend old\n    mode http\n    bind :8080\n    http-request redirect scheme https code 301\n";
    let (cfg, d) = ok(&all(&[front("web", &[":80", ":443 ssl crt /etc/a.pem"], ""), away.into()]));
    let old = cfg.sites.iter().find(|s| s.key() == "*@old").expect("a site");
    assert_eq!(old.http_request.iter().map(|r| r.text.as_str()).collect::<Vec<_>>(), ["redirect scheme https code 301"]);
    assert!(has_warning(&d, 6, "только перенаправляет"), "{d:#?}");
    // One that does nothing at all has nobody to answer for it.
    let idle = "frontend idle\n    mode http\n    bind :8080\n";
    let (cfg, d) = ok(&all(&[front("web", &[":80"], ""), idle.into()]));
    assert!(cfg.listen.more.is_empty() && has_warning(&d, 7, "не открывается"), "{d:#?}");
}

/// The certificate of `*` is what clients see that ask for another name, or for none, as in HAProxy the
/// first one of the frontend.
#[test]
fn each_address_with_tls_has_the_certificate_of_its_frontend() {
    let (cfg, d) = ok(&all(&[front("web", &[":443 ssl crt /etc/a.pem"], ""), front("in", &[":8443 ssl crt /etc/b.pem"], "")]));
    let certs: Vec<_> = cfg.sites.iter().map(|s| if let TlsMode::Manual { cert, .. } = &s.tls { cert.display().to_string() } else { panic!() }).collect();
    assert_eq!(certs, ["/etc/a.pem", "/etc/b.pem"]);
    assert!(!d.iter().any(|d| d.message.contains("сертификат по умолчанию")), "{d:#?}");
    let d = fail(&all(&[front("web", &[":443 ssl crt /etc/a.pem"], ""), front("in", &[":8443 ssl crt /etc/b.pem strict-sni"], "")]));
    assert!(d.iter().any(|d| d.message.contains("strict-sni")), "{d:#?}");
}

#[test]
fn a_scope_of_the_statistics_names_the_address() {
    let page = "listen stats\n    mode http\n    bind :8404\n    stats enable\n    stats auth a:b\n    stats scope .\n    stats scope in\n    stats scope web\n";
    let (cfg, _) = ok(&all(&[front("web", &[":80", ":443 ssl crt /etc/a.pem"], ""), front("in", &[":81"], ""), page.into()]));
    let page = cfg.sites.iter().find(|s| s.key() == "*@stats").unwrap();
    let Action::Stats(p) = &page.routes[0].action else { panic!() };
    assert_eq!(p.scope, ["stats", "in", "http", "https"]);
}

#[test]
fn no_two_listeners_have_one_port() {
    let tcp = "listen db\n    mode tcp\n    bind :81\n    server d1 10.0.0.3:5432\n";
    let d = fail(&(all(&[front("web", &[":80"], ""), front("in", &["127.0.0.1:81"], "")]) + tcp));
    assert!(d.iter().any(|d| d.message.contains("in (HTTP) и TCP :81")), "{d:#?}");
    let d = fail(&all(&[front("web", &[":80"], ""), front("in", &[":80 ssl crt /etc/a.pem"], "")]));
    assert!(d.iter().any(|d| d.message.contains("конфликтуют")), "{d:#?}");
}

/// `option independent-streams` is of the clients in a frontend and of the servers in a backend.
#[test]
fn independent_streams_go_to_the_side_that_they_are_of() {
    let src = |front: &str, back: &str| format!("defaults\n    option independent-streams\nfrontend web\n    mode http\n    bind :80\n{front}    default_backend app\nbackend app\n    mode http\n{back}    server s1 10.0.0.1:80\nlisten db\n    mode tcp\n    bind :5432\n    server s1 10.0.0.1:5432\n");
    let of = |src: &str| {
        let (cfg, _) = ok(src);
        let t = only_proxy(&cfg, "*").timeouts.clone();
        ((t.client_independent, t.server_independent), (cfg.tcp[0].client_timeouts.client_independent, cfg.tcp[0].pool.timeouts.server_independent))
    };
    let no = "    no option independent-streams\n";
    assert_eq!(of(&src("", "")), ((true, true), (true, true)));
    assert_eq!(of(&src(no, "")).0, (false, true));
    assert_eq!(of(&src("", no)).0, (true, false));
}

/// `option socket-stats` is of the addresses of its frontend.
#[test]
fn socket_stats_go_with_the_addresses_of_the_frontend() {
    let src = |front: &str| format!("frontend web\n    mode http\n    bind :80\n{front}    default_backend app\n{APP}listen db\n    mode tcp\n    bind :5432\n    option socket-stats\n    server s1 10.0.0.1:5432\n");
    let (cfg, _) = ok(&src("    option socket-stats\n"));
    assert!(cfg.listen.http_opts.socket_stats && cfg.tcp[0].listen_opts.socket_stats);
    assert!(!ok(&src("")).0.listen.http_opts.socket_stats);
    assert!(!ok(&src("    option socket-stats\n    no option socket-stats\n")).0.listen.http_opts.socket_stats);
}
