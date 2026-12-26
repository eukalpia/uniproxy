//! `reverse_proxy`, `basic_auth`, `forward_auth`, and what goes with them.

use uniproxy_config::model::{Action, Balance, CheckKind, Config, ObserveMode, OnError, Proxy as Servers};

use crate::support::*;

/// The servers of the only route with some.
fn servers(cfg: &Config) -> Servers {
    let all: Vec<&Servers> = cfg.sites.iter().flat_map(|s| &s.routes).filter_map(|r| if let Action::Proxy(p) = &r.action { Some(p) } else { None }).filter(|p| !p.backends.is_empty()).collect();
    assert_eq!(all.len(), 1, "{all:#?}");
    all[0].clone()
}

fn proxied(lines: &str) -> Servers {
    servers(&ok(&site(&format!("\treverse_proxy {lines}"))).0)
}

fn addresses(lines: &str) -> Vec<String> {
    proxied(lines).backends.iter().map(|b| format!("{}{}{}", b.addr, if b.tls { " tls" } else { "" }, if b.http2 { " h2" } else { "" })).collect()
}

#[test]
fn servers_in_every_form() {
    assert_eq!(addresses("app"), ["app:80"]);
    assert_eq!(addresses("a:1 b:2 {\n\t\tto c:3\n\t}"), ["a:1", "b:2", "c:3"]);
    assert_eq!(addresses("https://api.test"), ["api.test:443 tls"]);
    assert_eq!(addresses("h2c://grpc:50051"), ["grpc:50051 h2"]);
    assert_eq!(addresses("unix//run/app.sock"), ["unix:/run/app.sock"]);
    assert_eq!(addresses("unix+h2c//run/app.sock"), ["unix:/run/app.sock h2"]);
    assert_eq!(addresses("localhost:8001-8003"), ["localhost:8001", "localhost:8002", "localhost:8003"]);
    assert_eq!(addresses("api.test:443 {\n\t\ttransport http {\n\t\t\ttls\n\t\t}\n\t}"), ["api.test:443 tls"]);
    assert_eq!(addresses("grpc.test:443 {\n\t\ttransport http {\n\t\t\ttls\n\t\t\tversions 2\n\t\t}\n\t}"), ["grpc.test:443 tls h2"]);
    assert_eq!(addresses("grpc:1 {\n\t\ttransport http {\n\t\t\tversions h2c 2\n\t\t}\n\t}"), ["grpc:1 h2"]);
    refused(&site("\treverse_proxy {vars.to}:80"), 2, "подстановки");
    refused(&site("\treverse_proxy http://a/b"), 2, "пути");
    refused(&site("\treverse_proxy"), 2, "нет серверов");
    refused(&site("\treverse_proxy a:1 a:1"), 2, "дважды");
}

#[test]
fn servers_that_dns_names() {
    let (_, _, text) = ok(&site("\treverse_proxy {\n\t\tdynamic srv _http._tcp.app.test\n\t}\n\t"));
    assert!(text.contains("to: [\"_http._tcp.app.test\"]"), "{text}");
    let (_, _, text) = ok(&site("\treverse_proxy {\n\t\tdynamic a app.test 8080\n\t}\n\t"));
    assert!(text.contains("{addr: \"app.test:8080\", replicas: 20}"), "{text}");
    warned(&site("\treverse_proxy {\n\t\tdynamic a {\n\t\t\tname app.test\n\t\t\tport 80\n\t\t\trefresh 5s\n\t\t}\n\t}"), 3, "блок dns");
    refused(&site("\treverse_proxy {\n\t\tdynamic multi {\n\t\t}\n\t}"), 3, "dynamic");
}

#[test]
fn ways_to_choose_a_server() {
    for (policy, want) in [
        ("random", Balance::Random),
        ("random_choose 3", Balance::RandomDraws(3)),
        ("round_robin", Balance::RoundRobin),
        ("least_conn", Balance::LeastConn),
        ("first", Balance::First),
        ("ip_hash", Balance::Source),
        ("client_ip_hash", Balance::Source),
        ("query id", Balance::UrlParam("id".into())),
        ("header X-Key", Balance::Header("x-key".into())),
    ] {
        assert_eq!(proxied(&format!("a:1 b:2 {{\n\t\tlb_policy {policy}\n\t}}")).balance, want, "{policy}");
    }
    // Without a word Caddy takes any of them.
    assert_eq!(proxied("a:1 b:2").balance, Balance::Random);
    let p = proxied("a:1 b:2 {\n\t\tlb_policy weighted_round_robin 3 1\n\t}");
    assert_eq!(p.backends.iter().map(|b| b.weight).collect::<Vec<_>>(), [3, 1]);
    let p = proxied("a:1 b:2 {\n\t\tlb_policy cookie sticky secret\n\t}");
    assert_eq!(p.cookie.unwrap().name, "sticky");
    refused(&site("\treverse_proxy a:1 {\n\t\tlb_policy plugin\n\t}"), 3, "lb_policy plugin");
}

#[test]
fn nobody_is_checked_who_has_not_been_told_to_be() {
    assert!(!proxied("a:1").health.enabled);
    let h = proxied("a:1 {\n\t\thealth_uri /up\n\t\thealth_interval 10s\n\t\thealth_timeout 2s\n\t\thealth_fails 3\n\t\thealth_status 204\n\t\thealth_headers {\n\t\t\tHost inner.test\n\t\t\tX-A b\n\t\t}\n\t}").health;
    assert_eq!((h.enabled, h.path.as_deref(), h.every.as_secs(), h.timeout.as_secs(), h.rise, h.fall), (true, Some("/up"), 10, 2, 1, 3));
    assert_eq!(h.host.as_deref(), Some("inner.test"));
    let h = proxied("a:1 {\n\t\tfail_duration 30s\n\t\tmax_fails 5\n\t\tunhealthy_status 5xx\n\t}").health;
    assert_eq!((h.kind.clone(), h.every.as_secs(), h.observe, h.error_limit, h.on_error), (CheckKind::Tcp, 30, Some(ObserveMode::Layer7), 5, OnError::MarkDown));
}

#[test]
fn a_slow_answer_is_waited_for_as_in_caddy() {
    let t = proxied("a:1").timeouts;
    assert_eq!((t.connect.as_secs(), t.request.as_secs(), t.idle.as_secs()), (3, 3600, 3600));
    let t = proxied("a:1 {\n\t\ttransport http {\n\t\t\tdial_timeout 1s\n\t\t\tresponse_header_timeout 90s\n\t\t\tread_timeout 2m\n\t\t}\n\t}").timeouts;
    assert_eq!((t.connect.as_secs(), t.request.as_secs(), t.idle.as_secs()), (1, 90, 120));
}

#[test]
fn tls_to_a_server() {
    let p = proxied("https://10.0.0.1 {\n\t\ttransport http {\n\t\t\ttls_server_name api.test\n\t\t\ttls_trust_pool file /etc/ca.pem\n\t\t\ttls_client_auth /etc/c.pem /etc/c.key\n\t\t}\n\t}");
    assert_eq!((p.backend_tls.verify, p.backend_tls.ca.unwrap().display().to_string()), (true, "/etc/ca.pem".to_owned()));
    assert!(p.backend_tls.sni.is_some() && p.backend_tls.cert.is_some() && p.backend_tls.key.is_some());
    let src = site("\treverse_proxy https://a.test {\n\t\ttransport http {\n\t\t\ttls_insecure_skip_verify\n\t\t}\n\t}");
    warned(&src, 4, "не проверяется");
    assert!(!servers(&ok(&src).0).backend_tls.verify);
}

#[test]
fn a_server_with_tls_gets_its_own_name_as_host() {
    let set = |lines: &str| ok(&site(&format!("\treverse_proxy {lines}"))).0.sites[0].routes[0].headers.set.clone();
    assert_eq!(set("https://api.test"), [("host".to_owned(), "api.test".to_owned())]);
    assert_eq!(set("https://api.test:8443"), [("host".to_owned(), "api.test:8443".to_owned())]);
    assert_eq!(set("https://api.test {\n\t\theader_up Host {host}\n\t}"), []);
    assert_eq!(set("a.test:80 {\n\t\theader_up Host {upstream_hostport}\n\t}"), [("host".to_owned(), "a.test".to_owned())]);
    refused(&site("\treverse_proxy https://a.test https://b.test"), 2, "Host с адресом сервера");
}

#[test]
fn retries() {
    assert_eq!(proxied("a:1 {\n\t\tlb_retries 2\n\t}").retries, 2);
    assert_eq!(proxied("a:1 {\n\t\tlb_try_duration 1s\n\t}").retries, 4);
    warned(&site("\treverse_proxy a:1 {\n\t\tlb_try_duration 30s\n\t}"), 2, "не больше 10");
}

#[test]
fn only_this_proxy_gets_what_its_block_changes() {
    let (a, b) = (server("a", "200 OK", ""), server("b", "200 OK", ""));
    let p = Proxy::of(&site(&format!("\treverse_proxy /a/* {a} {{\n\t\trewrite /other{{uri}}\n\t\tmethod POST\n\t\theader_up X-A 1\n\t}}\n\treverse_proxy {b}")));
    let r = p.get("/a/x?y=1");
    assert_eq!((r.by(), r.target(), r.got("x-a").as_deref()), ("a", "/other/a/x?y=1", Some("1")));
    assert!(r.body.contains("\nPOST "), "{}", r.body);
    let r = p.get("/b");
    assert_eq!((r.by(), r.target(), r.got("x-a")), ("b", "/b", None));
}

#[test]
fn answers_of_a_server_can_be_taken_over() {
    let (a, b, c) = (server("a", "500 Internal Server Error", ""), server("b", "404 Not Found", "X-Accel-Redirect: /x\r\n"), server("c", "200 OK", ""));
    let block = "{\n\t\t@down status 5xx\n\t\t@moved {\n\t\t\tstatus 404\n\t\t\theader X-Accel-Redirect *\n\t\t}\n\t\thandle_response @down {\n\t\t\trespond \"down: {method}\" 503\n\t\t}\n\t\thandle_response @moved {\n\t\t\tredir /gone 301\n\t\t}\n\t}";
    let p = Proxy::of(&site(&format!("\treverse_proxy /a {a} {block}\n\treverse_proxy /b {b} {block}\n\treverse_proxy {c} {block}")));
    let r = p.get("/a");
    assert_eq!((r.status, r.body.as_str()), (503, "down: GET"));
    let r = p.get("/b");
    assert_eq!((r.status, r.header("location").as_deref()), (301, Some("/gone")));
    assert_eq!((p.get("/c").status, p.get("/c").by().to_owned()), (200, "c".to_owned()));
    let p = Proxy::of(&site(&format!("\treverse_proxy {a} {{\n\t\t@down status 5xx\n\t\treplace_status @down 418\n\t}}")));
    assert_eq!((p.get("/").status, p.get("/").by().to_owned()), (418, "a".to_owned()));
    refused(&site("\treverse_proxy a:1 {\n\t\thandle_response {\n\t\t\treverse_proxy b:1\n\t\t}\n\t}"), 4, "handle_response");
    refused(&site("\treverse_proxy a:1 {\n\t\thandle_response @none {\n\t\t\trespond x\n\t\t}\n\t}"), 3, "@none");
}

#[test]
fn what_makes_no_difference_is_silent_and_what_does_is_told() {
    let (_, said, _) = ok(&site("\treverse_proxy a:1 {\n\t\tflush_interval -1\n\t}"));
    assert!(said.is_empty(), "{said:?}");
    warned(&site("\treverse_proxy a:1 {\n\t\trequest_buffers 4k\n\t}"), 3, "request_buffers");
    refused(&site("\treverse_proxy a:1 {\n\t\tnothing\n\t}"), 3, "nothing");
    refused(&site("\treverse_proxy a:1 {\n\t\ttransport http {\n\t\t\tnothing\n\t\t}\n\t}"), 4, "nothing");
}

/// `U*U`, by bcrypt.
const HASH: &str = "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW";

#[test]
fn a_password_is_asked_for_where_the_matcher_says() {
    let a = server("a", "200 OK", "");
    let p = Proxy::of(&site(&format!("\treverse_proxy {a}\n\tbasic_auth /admin/* bcrypt \"My Realm\" {{\n\t\tann {HASH}\n\t}}")));
    assert_eq!(p.get("/x").by(), "a");
    for path in ["/admin/", "/ADMIN/x", "/%61dmin/x"] {
        let r = p.get(path);
        assert_eq!(r.status, 401, "{path}");
        assert!(r.header("www-authenticate").unwrap().contains("My Realm"), "{}", r.head);
    }
    assert_eq!(p.ask("GET /admin/x", "Authorization: Basic YW5uOndyb25n\r\n").status, 401);
    // `ann:U*U`
    assert_eq!(p.ask("GET /admin/x", "Authorization: Basic YW5uOlUqVQ==\r\n").by(), "a");
}

#[test]
fn lists_of_users() {
    let (cfg, _, _) = ok(&site(&format!("\tbasic_auth {{\n\t\tann {HASH}\n\t\tbob {HASH}\n\t}}\n\trespond in")));
    assert_eq!(cfg.userlists[0].users.len(), 2);
    refused(&site("\tbasic_auth {\n\t\tann secret\n\t}\n\trespond in"), 3, "не хеш bcrypt");
    refused(&site("\tbasic_auth {\n\t}\n\trespond in"), 2, "ни одного пользователя");
    refused(&site(&format!("\tbasic_auth argon2id {{\n\t\tann {HASH}\n\t}}\n\trespond in")), 2, "argon2id");
    // The hash is a secret, and is not repeated.
    let c = conv(&site("\tbasic_auth {\n\t\tann hunter2\n\t}\n\trespond in"));
    assert!(c.diagnostics.iter().all(|d| !d.message.contains("hunter2")));
}

#[test]
fn a_service_is_asked_before_the_request_goes_on() {
    let (good, bad, app) = (server("good", "200 OK", "Remote-User: ann\r\nX-Role: admin\r\n"), server("bad", "302 Found", "Location: /login\r\n"), server("app", "200 OK", ""));
    let ask = |to| format!("\thandle_path /app/* {{\n\t\tforward_auth /in/* {to} {{\n\t\t\turi /verify\n\t\t\tcopy_headers Remote-User X-Role>X-App-Role\n\t\t}}\n\t\trequest_header X-Seen {{header.Remote-User}}\n\t\treverse_proxy {app}\n\t}}\n\trespond none");
    let p = Proxy::of(&site(&ask(good)));
    let r = p.ask("GET /app/in/x", "Remote-User: root\r\nX-App-Role: root\r\n");
    assert_eq!((r.by(), r.target()), ("app", "/in/x"), "{}", p.yaml);
    assert_eq!((r.got("remote-user").as_deref(), r.got("x-app-role").as_deref(), r.got("x-role"), r.got("x-seen").as_deref()), (Some("ann"), Some("admin"), None, Some("ann")));
    // Where nobody is asked, nobody says who it is.
    let r = p.get("/app/out");
    assert_eq!((r.by(), r.got("remote-user")), ("app", None));
    assert_eq!(p.get("/x").body, "none");
    let p = Proxy::of(&site(&ask(bad)));
    let r = p.get("/app/in/x");
    assert_eq!((r.status, r.header("location").as_deref()), (302, Some("/login")));
    assert_eq!(p.get("/app/out").by(), "app");
}

#[test]
fn the_service_hears_the_path_that_the_block_has_made() {
    let (auth, app) = (server("auth", "401 Unauthorized", ""), server("app", "200 OK", ""));
    let p = Proxy::of(&site(&format!("\thandle_path /app/* {{\n\t\tforward_auth {auth} {{\n\t\t\turi /verify\n\t\t}}\n\t\treverse_proxy {app}\n\t}}\n\trespond none")));
    let r = p.get("/app/x?y=1");
    assert_eq!((r.status, r.target(), r.got("x-forwarded-uri").as_deref(), r.got("x-forwarded-method").as_deref()), (401, "/verify", Some("/x?y=1"), Some("GET")));
}

#[test]
fn what_cannot_be_said_of_the_service() {
    refused(&site("\tforward_auth a:1 {\n\t\turi /v?u={uri}\n\t}\n\treverse_proxy b:1"), 3, "постоянный путь");
    refused(&site("\tforward_auth a:1 {\n\t\theader_up X-Key secret\n\t}\n\treverse_proxy b:1"), 3, "X-Key");
    refused(&site("\tforward_auth a:1\n\tforward_auth b:1\n\treverse_proxy c:1"), 4, "несколько forward_auth");
    ok(&site("\tforward_auth a:1 {\n\t\turi /v\n\t\theader_up X-Forwarded-Method {method}\n\t}\n\treverse_proxy b:1"));
}

#[test]
fn a_body_that_is_too_large() {
    let a = server("a", "200 OK", "");
    let p = Proxy::of(&site(&format!("\trequest_body /up/* {{\n\t\tmax_size 10B\n\t}}\n\treverse_proxy {a}")));
    let send = |path: &str, n: usize| p.ask(&format!("POST {path}"), &format!("Content-Length: {n}\r\n")).status;
    assert_eq!(send("/up/x", 11), 413);
    // (The server of the test answers before the body.)
    assert_eq!(p.get("/up/x").by(), "a");
    let (cfg, _, _) = ok(&site("\trequest_body {\n\t\tmax_size 10MB\n\t}\n\trequest_body /big/* {\n\t\tmax_size 5MB\n\t}\n\treverse_proxy a:1"));
    let sizes: Vec<_> = cfg.sites[0].routes.iter().map(|r| r.max_body).collect();
    assert_eq!(sizes.len(), 2, "{sizes:?}");
    refused(&site("\trequest_body {\n\t\tmax_size lots\n\t}\n\trespond a"), 3, "lots");
}
