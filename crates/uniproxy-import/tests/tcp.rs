//! TCP-режим: фронтенд `mode tcp` становится TCP-listener-ом.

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
    assert_eq!(l.balance, Balance::First);
    assert_eq!(l.backends.len(), 2);
    assert!(l.backends[1].backup);
    assert!(l.health.enabled);
    assert_eq!(l.health.path, None);
    assert_eq!(l.health.every, Duration::from_secs(3));
    assert_eq!(l.timeouts.connect, Duration::from_secs(3));
    assert_eq!(l.max_connections, 500);
}

#[test]
fn tcp_idle_timeout_is_smaller_of_client_and_server_with_approximation_warning() {
    let (cfg, diags) = ok(PG);
    // client 30m и server 10m: берём меньший, 10m.
    assert_eq!(cfg.tcp[0].timeouts.idle, Duration::from_secs(10 * 60));
    assert!(has_warning(&diags, 5, "приблизительно"), "{diags:#?}");
}

#[test]
fn tcp_accept_proxy_on_bind() {
    let src = PG.replace("bind :5432", "bind :5432 accept-proxy");
    let (cfg, _) = ok(&src);
    assert!(cfg.tcp[0].accept_proxy);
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
    assert_eq!(cfg.tcp[0].send_proxy, ProxyProtocol::V2);
}

#[test]
fn send_proxy_on_some_servers_only_is_error() {
    let src = PG.replace(
        "check inter 3s fall 2 rise 1\n",
        "check inter 3s fall 2 rise 1 send-proxy\n",
    );
    let d = fail(&src);
    assert!(has_error(&d, 13, "send-proxy"), "{d:#?}");
}

#[test]
fn tcp_rejects_uri_balance() {
    let src = PG.replace("balance first", "balance uri");
    let d = fail(&src);
    assert!(has_error(&d, 9, "uri"), "{d:#?}");
}

#[test]
fn tcp_rejects_http_check() {
    let src = PG.replace("    server d1", "    option httpchk GET /\n    server d1");
    let d = fail(&src);
    assert!(has_error(&d, 12, "httpchk"), "{d:#?}");
}

#[test]
fn tcp_frontend_with_conditional_use_backend_is_error() {
    let src = "frontend pg\n\
               \x20   bind :5432\n\
               \x20   mode tcp\n\
               \x20   acl x always_true\n\
               \x20   use_backend db if x\n\
               backend db\n\
               \x20   mode tcp\n\
               \x20   server d1 10.0.1.1:5432\n";
    let d = fail(src);
    assert!(has_error(&d, 5, "TCP"), "{d:#?}");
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
    assert_eq!(cfg.tcp[0].retries, 5);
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
    assert_eq!(cfg.tcp[0].backends.iter().map(|b| b.disabled).collect::<Vec<_>>(), [false, true]);
}

/// Nothing ties a TCP client to a server, so nobody would wait for this one.
#[test]
fn maxqueue_in_tcp_is_left_out_and_said_so() {
    let (cfg, diags) = ok("listen db\n    mode tcp\n    bind :5432\n    server a 10.0.0.1:5432 maxconn 5 maxqueue 7\n");
    assert_eq!((cfg.tcp[0].backends[0].max_connections, cfg.tcp[0].backends[0].maxqueue), (Some(5), 0));
    assert!(diags.iter().any(|d| d.message.contains("maxqueue")), "{diags:#?}");
}
