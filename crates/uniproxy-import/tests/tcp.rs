//! TCP-режим: фронтенд `mode tcp` становится TCP-listener-ом.

use uniproxy_config::model::CertRef;
use crate::common;
use common::*;
use std::time::Duration;
use uniproxy_config::model::*;

const PG: &str = "frontend pg\n\
    \x20   bind :5432\n\
    \x20   mode tcp\n\
    \x20   maxconn 500\n\
    \x20   timeout client 30m\n\
    \x20   default_backend db\n\
    backend db\n\
    \x20   mode tcp\n\
    \x20   balance first\n\
    \x20   timeout connect 3s\n\
    \x20   timeout server 10m\n\
    \x20   server d1 10.0.1.1:5432 check inter 3s fall 2 rise 1\n\
    \x20   server d2 10.0.1.2:5432 check inter 3s fall 2 rise 1 backup\n";

#[test]
fn postgres_style_tcp_listener_with_backup_and_health() {
    let (cfg, _) = ok(PG);
    assert_eq!(cfg.tcp.len(), 1);
    let l = &cfg.tcp[0];
    assert_eq!(l.listen, Address::Any { port: 5432 });
    assert_eq!(l.pool.balance, Balance::First);
    assert_eq!(l.pool.backends.len(), 2);
    assert!(l.pool.backends[1].backup);
    assert!(l.pool.health.enabled);
    assert_eq!(l.pool.health.path, None);
    assert_eq!(l.pool.health.every, Duration::from_secs(3));
    assert_eq!(l.pool.timeouts.connect, Duration::from_secs(3));
    assert_eq!(l.max_connections, 500);
}

#[test]
fn tcp_timeouts_are_those_of_the_client_and_of_the_server() {
    let of = |src: &str| {
        let t = ok(src).0.tcp.remove(0);
        (t.client_timeouts, t.pool.timeouts)
    };
    let minutes = |n: u64| Duration::from_secs(n * 60);
    let (c, t) = of(PG);
    assert_eq!((c.client, t.idle), (Some(minutes(30)), minutes(10)));
    assert_eq!((c.client_fin, t.server_fin), (None, None));

    let (c, _) = of(&PG.replace("timeout client 30m\n", "timeout client 30m\n    timeout client-fin 1m\n"));
    assert_eq!(c.client_fin, Some(minutes(1)));
    // A tunnel counts for both ends, as HAProxy does.
    let (c, t) = of(&PG.replace("timeout client 30m\n", "timeout client 30m\n    timeout tunnel 60m\n"));
    assert_eq!((c.client, t.idle), (Some(minutes(60)), minutes(60)));
}

#[test]
fn tcp_accept_proxy_on_bind() {
    let src = PG.replace("bind :5432", "bind :5432 accept-proxy");
    let (cfg, _) = ok(&src);
    assert!(cfg.tcp[0].accept_proxy.is_on());
}

#[test]
fn send_proxy_v2_on_all_servers_becomes_listener_send_proxy() {
    let src = PG
        .replace(
            "check inter 3s fall 2 rise 1\n",
            "check inter 3s fall 2 rise 1 send-proxy-v2\n",
        )
        .replace("backup\n", "backup send-proxy-v2\n");
    let (cfg, _) = ok(&src);
    assert!(cfg.tcp[0].pool.backends.iter().all(|b| b.send_proxy == ProxyProtocol::V2));
}

#[test]
fn send_proxy_is_an_option_of_each_server() {
    let src = PG.replace("check inter 3s fall 2 rise 1\n", "check inter 3s fall 2 rise 1 send-proxy\n");
    let (cfg, _) = ok(&src);
    let of: Vec<_> = cfg.tcp[0].pool.backends.iter().map(|b| b.send_proxy).collect();
    assert!(of.contains(&ProxyProtocol::V1) && of.contains(&ProxyProtocol::Off), "{of:?}");
}

#[test]
fn tcp_rejects_uri_balance() {
    let src = PG.replace("balance first", "balance uri");
    let d = fail(&src);
    assert!(has_error(&d, 9, "uri"), "{d:#?}");
}

/// A conditional `use_backend` in TCP is a route of the listener, with the ACL it names.
#[test]
fn tcp_frontend_with_conditional_use_backend_is_a_route() {
    let src = "frontend pg\n\
               \x20   bind :5432\n\
               \x20   mode tcp\n\
               \x20   acl x always_true\n\
               \x20   use_backend db if x\n\
               backend db\n\
               \x20   mode tcp\n\
               \x20   server d1 10.0.1.1:5432\n";
    let (cfg, _) = ok(src);
    let l = &cfg.tcp[0];
    assert!(l.pool.backends.is_empty(), "no default backend: no servers of its own");
    assert_eq!(l.routes.len(), 1);
    assert_eq!(l.routes[0].cond.as_ref().map(|c| c.text.as_str()), Some("if x"));
    assert_eq!(l.routes[0].pool.backends.len(), 1);
    assert!(l.acls.iter().any(|a| a.name == "x"), "the ACL of the route is the listener's");
}

#[test]
fn tcp_request_rule_is_kept_in_tcp_mode() {
    let src = PG.replace(
        "    default_backend db\n",
        "    tcp-request content reject\n    default_backend db\n",
    );
    let (cfg, _) = ok(&src);
    assert_eq!(cfg.tcp[0].tcp_request[0].text, "content reject");
}

#[test]
fn tcp_retries_and_maxconn_map_to_listener_fields() {
    let src = PG.replace("    balance first\n", "    balance first\n    retries 5\n");
    let (cfg, _) = ok(&src);
    assert_eq!(cfg.tcp[0].pool.retries, 5);
}

#[test]
fn tcp_bind_list_creates_one_listener_per_address() {
    let src = PG.replace("bind :5432", "bind 10.0.0.1:5432,10.0.0.2:5432");
    let (cfg, _) = ok(&src);
    assert_eq!(cfg.tcp.len(), 2);
    assert_eq!(
        cfg.tcp[1].listen,
        Address::Ip("10.0.0.2:5432".parse().unwrap())
    );
}

#[test]
fn tcp_listener_without_backend_is_error() {
    let src = "frontend pg\n\
               \x20   bind :5432\n\
               \x20   mode tcp\n";
    let d = fail(src);
    assert!(has_error(&d, 1, "бэкенд"), "{d:#?}");
}

#[test]
fn a_disabled_tcp_server_stays_disabled() {
    let (cfg, _) = ok("listen db\n    mode tcp\n    bind :5432\n    server a 10.0.0.1:5432\n    server b 10.0.0.2:5432 disabled\n");
    assert_eq!(cfg.tcp[0].pool.backends.iter().map(|b| b.disabled).collect::<Vec<_>>(), [false, true]);
}

/// Nothing ties a TCP client to a server, so nobody would wait for this one.
#[test]
fn maxqueue_in_tcp_is_left_out_and_said_so() {
    let (cfg, diags) = ok("listen db\n    mode tcp\n    bind :5432\n    server a 10.0.0.1:5432 maxconn 5 maxqueue 7\n");
    assert_eq!((cfg.tcp[0].pool.backends[0].max_connections, cfg.tcp[0].pool.backends[0].maxqueue), (Some(5), 0));
    assert!(diags.iter().any(|d| d.message.contains("maxqueue")), "{diags:#?}");
}

/// The block `tls` of the TCP listener with these options on its `bind`.
fn tls_with(options: &str) -> TcpTls {
    ok(&PG.replace("bind :5432", &format!("bind :5432 {options}"))).0.tcp[0].tls.clone().expect("tls")
}

#[test]
fn ssl_on_a_tcp_bind_becomes_the_tls_of_its_listener() {
    assert_eq!(ok(PG).0.tcp[0].tls, None);
    let t = tls_with("ssl crt /etc/db.pem");
    assert_eq!((t.cert, t.key, t.certs), (Some("/etc/db.pem".into()), None, vec![]));
    assert_eq!((t.policy, t.client_auth), (TlsPolicy::default(), None));

    let t = tls_with("ssl crt /etc/a.pem crt /etc/certs/ default-crt /etc/d.pem alpn imap,pop3 ca-file /etc/ca.pem verify optional ssl-min-ver TLSv1.3 no-tls-tickets");
    assert_eq!(t.cert, Some("/etc/d.pem".into()));
    assert_eq!(t.certs, [CertRef::Path("/etc/a.pem".into()), CertRef::Path("/etc/certs/".into())]);
    assert_eq!(t.alpn, ["imap", "pop3"]);
    assert_eq!(t.client_auth, Some(ClientAuth { ca: "/etc/ca.pem".into(), required: false, crl: None, ca_names: true, ca_verify: None, ignored: Default::default() }));
    assert_eq!((t.policy.min_version, t.policy.tickets), (TlsVersion::Tls13, false));

    let strict = tls_with("ssl crt /etc/a.pem strict-sni");
    assert_eq!((strict.cert, strict.certs), (None, vec![CertRef::Path("/etc/a.pem".into())]));
}

/// Every bind has its own TLS, and what an HTTPS frontend says is not for them.
#[test]
fn the_tls_of_a_tcp_bind_is_its_own() {
    let web = "frontend web\n    mode http\n    bind :443 ssl crt /etc/w.pem ssl-min-ver TLSv1.3\n    default_backend app\n\
               backend app\n    mode http\n    server s1 10.0.0.1:8080\n";
    let two = PG.replace("bind :5432", "bind :5432\n    bind :5433 ssl crt /etc/db.pem");
    let cfg = ok(&format!("{web}{two}")).0;
    assert_eq!(cfg.tls.policy.min_version, TlsVersion::Tls13);
    assert_eq!(cfg.tcp[0].tls, None);
    assert_eq!(cfg.tcp[1].tls.as_ref().unwrap().policy, TlsPolicy::default());
}

#[test]
fn tls_settings_of_a_tcp_bind_that_make_no_sense() {
    for (options, needle) in [
        ("ssl crt /etc/a.pem no-tlsv12 no-tlsv13", "ни одной версии TLS"),
        ("verify required ca-file /etc/ca.pem", "без ssl"),
        ("strict-sni", "strict-sni без ssl"),
        ("ssl", "ssl без crt"),
    ] {
        let d = fail(&PG.replace("bind :5432", &format!("bind :5432 {options}")));
        assert!(has_error(&d, 2, needle), "{options}: {d:#?}");
    }
}
