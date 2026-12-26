//! Правила типизированной схемы и семантической проверки. Каждый кейс содержит один
//! дефект (кроме отдельного теста на сбор всех ошибок), и ожидается точный текст
//! `file:line:col: сообщение — подсказка`.

use uniproxy_config::from_yaml;

fn errs(src: &str) -> Vec<String> {
    match from_yaml(src, "config.yaml") {
        Ok(_) => Vec::new(),
        Err(list) => list.iter().map(|e| e.to_string()).collect(),
    }
}

/// Проверяет, что ровно одна ошибка совпадает с ожидаемой строкой.
fn one(src: &str, expected: &str) {
    assert_eq!(errs(src), vec![expected.to_string()], "source:\n{src}");
}

const ALLOWED_ROUTE_KEYS: &str =
    "name, id, guid, path, methods, header, query, if, unless, by_name, use_route, to, files, redirect, balance, hash, health, timeouts, backend_tls, server_socket, cookie, retries, retry_on, redispatch, persist, use_server, force_persist, ignore_persist, be_unpublished, force_be_switch, stick, allbackups, abort_on_close, prefer_last_server, fullconn, pool_max_conn, pool_purge_delay, max_keep_alive_queue, server_state, checkcache, headers, response_headers, http_request, http_response, http_after_response, fastcgi, uwsgi, scgi, bandwidth, alerts, spoe, forward_auth, tracing, stats, max_body, mirror, replace, signed, ssi, charset";

#[test]
fn unknown_route_key_suggests_nearest_name() {
    // Пример из спецификации: helth -> health.
    let src = "sites:\n  api.example.com:\n    routes:\n      - path: /v1/*\n        to: 10.0.0.1:8080\n        helth: {path: /health}\n";
    one(
        src,
        "config.yaml:6:9: неизвестный ключ \"helth\" — может быть, \"health\"?",
    );
}

#[test]
fn unknown_top_level_key_without_near_match_lists_allowed_keys() {
    let src = "zzz: 1\nsites:\n  a.com:\n    to: a:1\n";
    one(
        src,
        "config.yaml:1:1: неизвестный ключ \"zzz\" — допустимые ключи: listen, tls, acme, log, limits, checks, sites, tcp, userlists, run, api, server_state, stats_file, stick_tables, bandwidth, http_errors, trusted_proxies, dns, resolvers, log_profiles, loggers, fastcgi_apps, rings, log_forwards, mailers, peers, vrrp, set_vars, http_err_codes, http_fail_codes, spoe, tracing, udp, snippets",
    );
}

#[test]
fn a_very_long_unknown_key_gets_the_allowed_list_without_measuring_it() {
    // The table of distances is as big as both keys; a key of this length is not measured.
    let key = "k".repeat(100_000);
    let src = format!("? {key}\n: 1\nsites:\n  a.com:\n    to: a:1\n");
    let errors = errs(&src);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("допустимые ключи: listen, tls"), "{}", errors[0]);
}

#[test]
fn unknown_key_within_two_edits_suggests_sites() {
    let src = "sitse:\n  a.com:\n    to: a:1\nsites:\n  b.com:\n    to: b:1\n";
    one(
        src,
        "config.yaml:1:1: неизвестный ключ \"sitse\" — может быть, \"sites\"?",
    );
}

#[test]
fn unknown_key_in_manual_tls_suggests_cert() {
    let src = "sites:\n  example.com:\n    tls:\n      cert: /a.pem\n      key: /b.pem\n      cer: /c.pem\n    to: 10.0.0.1:8080\n";
    one(
        src,
        "config.yaml:6:7: неизвестный ключ \"cer\" — может быть, \"cert\"?",
    );
}

#[test]
fn unknown_timeout_key_suggests_connect() {
    let src = "sites:\n  example.com:\n    routes:\n      - path: /a\n        to: 10.0.0.1:8080\n        timeouts: {conect: 1s}\n";
    one(
        src,
        "config.yaml:6:20: неизвестный ключ \"conect\" — может быть, \"connect\"?",
    );
}

#[test]
fn route_keys_list_is_in_the_error_hint_when_nothing_is_close() {
    let src = "sites:\n  example.com:\n    routes:\n      - path: /a\n        to: 10.0.0.1:8080\n        zzzzzz: 1\n";
    one(
        src,
        &format!(
            "config.yaml:6:9: неизвестный ключ \"zzzzzz\" — допустимые ключи: {ALLOWED_ROUTE_KEYS}"
        ),
    );
}

#[test]
fn missing_required_key_is_reported_at_the_mapping() {
    let src = "sites:\n  example.com:\n    to: [{weight: 3}]\n";
    one(
        src,
        "config.yaml:3:10: обязательный ключ \"addr\" отсутствует",
    );
}

#[test]
fn yes_is_not_a_bool() {
    let src = "sites:\n  example.com:\n    to:\n      - addr: 10.0.0.1:8080\n        backup: yes\n";
    one(
        src,
        "config.yaml:5:17: ожидалось true или false — в YAML 1.2 yes, no, on и off — это строки; используйте true или false",
    );
}

#[test]
fn quoted_bool_is_rejected() {
    let src =
        "sites:\n  example.com:\n    to:\n      - addr: 10.0.0.1:8080\n        backup: \"true\"\n";
    one(src, "config.yaml:5:17: значение должно быть без кавычек");
}

#[test]
fn quoted_integer_is_rejected() {
    let src = "sites:\n  example.com:\n    routes:\n      - path: /old/*\n        redirect:\n          to: \"https://example.com/new\"\n          code: \"301\"\n";
    one(src, "config.yaml:7:17: значение должно быть без кавычек");
}

#[test]
fn address_without_port_is_rejected() {
    let src = "sites:\n  example.com:\n    to: [10.0.0.1]\n";
    one(
        src,
        "config.yaml:3:10: неверный адрес \"10.0.0.1\" — формат: host:port, [v6]:port, :port или unix:/путь",
    );
}

#[test]
fn port_with_leading_zero_is_rejected() {
    let src = "sites:\n  example.com:\n    to: [10.0.0.1:08]\n";
    one(
        src,
        "config.yaml:3:10: ведущие нули недопустимы: \"08\" — напишите 8",
    );
}

#[test]
fn backend_weight_out_of_range_is_rejected() {
    let src = "sites:\n  example.com:\n    to: [{addr: a:1, weight: 300}]\n";
    one(
        src,
        "config.yaml:3:30: вес должен быть от 0 до 256: \"300\"",
    );
}

#[test]
fn health_rise_zero_is_rejected() {
    let src = "sites:\n  example.com:\n    routes:\n      - path: /a\n        to: 10.0.0.1:8080\n        health: {rise: 0}\n";
    one(src, "config.yaml:6:24: rise должен быть не меньше 1");
}

#[test]
fn redirect_code_must_be_in_the_allowed_set() {
    let src = "sites:\n  example.com:\n    routes:\n      - path: /old/*\n        redirect:\n          to: \"https://example.com/new\"\n          code: 309\n";
    one(
        src,
        "config.yaml:7:17: код редиректа должен быть одним из 301, 302, 303, 307, 308",
    );
}

#[test]
fn route_with_both_to_and_redirect_is_rejected() {
    let src = "sites:\n  example.com:\n    routes:\n      - path: /old/*\n        to: 10.0.0.1:8080\n        redirect:\n          to: \"https://example.com/new\"\n";
    one(
        src,
        "config.yaml:4:9: to и redirect нельзя использовать вместе",
    );
}

#[test]
fn route_with_neither_to_nor_redirect_is_rejected() {
    let src = "sites:\n  example.com:\n    routes:\n      - path: /old/*\n";
    one(
        src,
        "config.yaml:4:9: маршрут должен содержать to, files, redirect, use_route или stats",
    );
}

#[test]
fn site_without_to_or_routes_is_rejected_at_its_host() {
    let src = "sites:\n  example.com:\n    tls: auto\n";
    one(src, "config.yaml:2:3: сайт должен содержать to, files или routes");
}

#[test]
fn site_with_to_and_routes_is_rejected() {
    let src = "sites:\n  example.com:\n    to: 10.0.0.1:8080\n    routes:\n      - path: /a\n        to: 10.0.0.2:8080\n";
    one(
        src,
        "config.yaml:2:3: to и routes нельзя использовать вместе",
    );
}

#[test]
fn duplicate_site_after_normalization_is_rejected() {
    let src =
        "sites:\n  example.com:\n    to: 10.0.0.1:8080\n  Example.com:\n    to: 10.0.0.2:8080\n";
    one(
        src,
        "config.yaml:4:3: сайт \"example.com\" уже объявлен — первое объявление: 2:3",
    );
}

#[test]
fn identical_routes_in_one_site_are_rejected() {
    let src = "sites:\n  example.com:\n    routes:\n      - path: /a\n        to: 10.0.0.1:8080\n      - path: /a\n        to: 10.0.0.1:8080\n";
    one(
        src,
        "config.yaml:6:9: идентичный маршрут уже объявлен в этом сайте — первое объявление: 4:9",
    );
}

#[test]
fn duplicate_backend_address_is_rejected() {
    let src = "sites:\n  example.com:\n    to: [10.0.0.1:8080, 10.0.0.1:8080]\n";
    one(
        src,
        "config.yaml:3:25: адрес \"10.0.0.1:8080\" уже есть в списке to — первое объявление: 3:10",
    );
}

#[test]
fn empty_to_list_is_rejected() {
    let src = "sites:\n  example.com:\n    to: []\n";
    one(src, "config.yaml:3:9: список to пуст");
}

#[test]
fn invalid_host_name_is_rejected() {
    let src = "sites:\n  \"ex ample.com\":\n    to: 10.0.0.1:8080\n";
    one(
        src,
        "config.yaml:2:3: неверное имя хоста \"ex ample.com\" — допустимы буквы, цифры, дефис и точки; шаблон: \"*.example.com\"",
    );
}

#[test]
fn wildcard_not_in_first_label_is_rejected() {
    let src = "sites:\n  \"a.*.com\":\n    to: 10.0.0.1:8080\n";
    one(
        src,
        "config.yaml:2:3: \"*\" допустим только в начале имени хоста — например \"*.example.com\", или просто \"*\" для всех остальных хостов",
    );
}

#[test]
fn route_path_must_start_with_slash() {
    let src =
        "sites:\n  example.com:\n    routes:\n      - path: v1/*\n        to: 10.0.0.1:8080\n";
    one(src, "config.yaml:4:15: путь должен начинаться с \"/\"");
}

#[test]
fn star_only_allowed_as_last_segment() {
    let src =
        "sites:\n  example.com:\n    routes:\n      - path: /a*b\n        to: 10.0.0.1:8080\n";
    one(
        src,
        "config.yaml:4:15: \"*\" допустим только как последний сегмент: /v1/*",
    );
}

#[test]
fn methods_must_be_uppercase() {
    let src = "sites:\n  example.com:\n    routes:\n      - path: /a\n        methods: [get]\n        to: 10.0.0.1:8080\n";
    one(
        src,
        "config.yaml:5:19: метод должен быть заглавными латинскими буквами: \"get\"",
    );
}

#[test]
fn methods_must_be_a_list() {
    let src = "sites:\n  example.com:\n    routes:\n      - path: /a\n        methods: GET\n        to: 10.0.0.1:8080\n";
    one(src, "config.yaml:5:18: ожидался список");
}

#[test]
fn invalid_header_name_in_matcher_is_rejected_at_key() {
    let src = "sites:\n  example.com:\n    routes:\n      - path: /a\n        header: {\"bad name\": x}\n        to: 10.0.0.1:8080\n";
    one(src, "config.yaml:5:18: неверное имя заголовка \"bad name\"");
}

#[test]
fn control_characters_in_header_value_are_rejected() {
    let src = "sites:\n  example.com:\n    routes:\n      - path: /a\n        to: 10.0.0.1:8080\n        headers:\n          set: {x-a: \"a\\nb\"}\n";
    one(
        src,
        "config.yaml:7:22: значение заголовка содержит недопустимые символы",
    );
}

#[test]
fn invalid_header_name_in_remove_is_rejected() {
    let src = "sites:\n  example.com:\n    routes:\n      - path: /a\n        to: 10.0.0.1:8080\n        headers:\n          remove: [\"x y\"]\n";
    one(src, "config.yaml:7:20: неверное имя заголовка \"x y\"");
}

#[test]
fn redirect_target_must_be_http_or_https() {
    let src = "sites:\n  example.com:\n    routes:\n      - path: /old\n        redirect:\n          to: ftp://example.com/new\n";
    one(
        src,
        "config.yaml:6:15: адрес редиректа должен начинаться с http:// или https://",
    );
}

#[test]
fn header_rules_are_rejected_on_redirect_route() {
    let src = "sites:\n  example.com:\n    routes:\n      - path: /old\n        redirect:\n          to: \"https://example.com/new\"\n        headers:\n          set: {x-a: b}\n";
    one(
        src,
        "config.yaml:7:9: ключ \"headers\" нельзя использовать вместе с redirect",
    );
}

#[test]
fn matcher_style_header_under_headers_is_an_unknown_key() {
    // Частая ошибка: условие по заголовку написано в блоке правил.
    let src = "sites:\n  example.com:\n    routes:\n      - path: /a\n        headers: {x-api-key: \"*\"}\n        to: 10.0.0.1:8080\n";
    one(
        src,
        "config.yaml:5:19: неизвестный ключ \"x-api-key\" — допустимые ключи: set, remove",
    );
}

#[test]
fn proxy_keys_are_rejected_on_redirect_route() {
    let src = "sites:\n  example.com:\n    routes:\n      - path: /old\n        redirect:\n          to: \"https://example.com/new\"\n        balance: first\n";
    one(
        src,
        "config.yaml:7:9: ключ \"balance\" нельзя использовать вместе с redirect",
    );
}

#[test]
fn manual_tls_requires_key() {
    let src = "sites:\n  example.com:\n    tls: {cert: /a.pem}\n    to: 10.0.0.1:8080\n";
    one(
        src,
        "config.yaml:3:10: обязательный ключ \"key\" отсутствует",
    );
}

#[test]
fn tls_string_must_be_auto_or_off() {
    let src = "sites:\n  example.com:\n    tls: on\n    to: 10.0.0.1:8080\n";
    one(
        src,
        "config.yaml:3:10: недопустимое значение \"on\" — допустимо: auto, internal, on_demand, off или блок с полями cert и key",
    );
}

#[test]
fn health_on_is_not_valid() {
    let src = "sites:\n  example.com:\n    routes:\n      - path: /a\n        to: 10.0.0.1:8080\n        health: on\n";
    one(
        src,
        "config.yaml:6:17: проверки \"on\" нет в разделе checks — допустимо: off, имя из раздела checks или блок",
    );
}

#[test]
fn zero_duration_is_rejected() {
    let src = "sites:\n  example.com:\n    routes:\n      - path: /a\n        to: 10.0.0.1:8080\n        health: {every: 0s}\n";
    one(src, "config.yaml:6:25: длительность должна быть больше 0");
}

#[test]
fn rate_limit_format_is_checked() {
    let src = "sites:\n  example.com:\n    rate_limit: 100/s\n    to: 10.0.0.1:8080\n";
    one(
        src,
        "config.yaml:3:17: неверная скорость \"100/s\" — формат: 100/s per ip или 1000/m per header:x-api-key",
    );
}

#[test]
fn http_and_https_ports_must_not_collide() {
    let src = "listen:\n  http: \":8080\"\n  https: \":8080\"\nsites:\n  example.com:\n    to: 10.0.0.1:8080\n";
    one(
        src,
        "config.yaml:3:10: порт 8080 уже занят — первое объявление: 2:9",
    );
}

#[test]
fn tcp_port_colliding_with_default_http_port_is_rejected() {
    let src = "tcp:\n  - listen: \":80\"\n    to: 10.0.0.1:5432\nsites:\n  example.com:\n    to: 10.0.0.1:8080\n";
    one(
        src,
        "config.yaml:2:13: порт 80 уже занят — первое объявление: listen.http, значение по умолчанию (выключить: listen.http: off)",
    );
}

#[test]
fn a_site_that_needs_a_listener_that_is_off_is_rejected() {
    let site = |listen: &str, tls: &str| format!("listen: {{ {listen} }}\nsites:\n  a.com:\n{tls}    to: a:1\n");
    one(&site("https: off", "    tls: auto\n"), "config.yaml:4:10: сайту нужен HTTPS, а listen.https выключен");
    one(&site("https: off", "    tls: { cert: c.pem, key: k.pem }\n"), "config.yaml:4:10: сайту нужен HTTPS, а listen.https выключен");
    one(&site("http: off", "    tls: off\n"), "config.yaml:4:10: сайт работает только по HTTP (tls: off), а listen.http выключен");
    one(
        &site("http: off", ""),
        "config.yaml:4:5: автоматический сертификат выдаётся через HTTP, а listen.http выключен: задайте tls: {cert, key}",
    );
    // Whether the files have the name is seen at the start, when they are read.
    for tls in ["certs: [/etc/certs/]", "crt_lists: [/etc/web.list]", "default_cert: /etc/a.pem"] {
        uniproxy_config::from_yaml(&format!("{}tls: {{ {tls} }}\n", site("http: off", "")), "config.yaml").unwrap();
    }
    // Only http-01 asks over HTTP.
    let sections = "acme:\n  dns: { ca: \"https://ca.test/dir\", challenge: dns-01, dns_cli: true }\n  web: { ca: \"https://ca.test/dir\" }\n";
    let load = |text: String| uniproxy_config::from_yaml(&text, "config.yaml");
    for tls in ["acme_challenge: tls-alpn-01", "acme_challenge: dns-01, acme_dns_cli: true"] {
        load(format!("{}tls: {{ {tls} }}\n", site("http: off", ""))).unwrap();
    }
    load(format!("{}{sections}", site("http: off", "    tls: { acme: dns }\n"))).unwrap();
    let refused = load(format!("{}{sections}", site("http: off", "    tls: { acme: web }\n"))).unwrap_err();
    assert!(refused.len() == 1 && refused[0].to_string().starts_with("config.yaml:4:10: автоматический сертификат выдаётся через HTTP"), "{refused:?}");
    one(
        &site("http: off, https: off", ""),
        "config.yaml:4:5: сайт недоступен: listen.http и listen.https выключены",
    );
}

#[test]
fn listen_must_be_port_or_ip_not_hostname() {
    let src = "tcp:\n  - listen: db:5432\n    to: 10.0.0.1:5432\n";
    one(
        src,
        "config.yaml:2:13: адрес listen должен быть :порт, IP:порт или unix:/путь",
    );
}

#[test]
fn backend_needs_a_host() {
    let src = "sites:\n  example.com:\n    to: [\":5432\"]\n";
    one(src, "config.yaml:3:10: для бэкенда нужен хост: host:port");
}

#[test]
fn tcp_rejects_http_only_balance() {
    let src = "tcp:\n  - listen: \":5432\"\n    to: 10.0.0.1:5432\n    balance: uri\n";
    one(
        src,
        "config.yaml:4:14: балансировка \"uri\" недопустима для tcp",
    );
}

#[test]
fn tcp_rejects_redirect_key() {
    let src = "tcp:\n  - listen: \":5432\"\n    to: 10.0.0.1:5432\n    redirect: x\n";
    one(
        src,
        "config.yaml:4:5: неизвестный ключ \"redirect\" — допустимые ключи: name, id, guid, listen, alerts, to, return, pass, balance, hash, health, timeouts, tls, backend_tls, server_socket, acls, tcp_request, tcp_response, stick, use_server, force_persist, persist, redispatch, allbackups, server_state, fullconn, persist_rdp_cookie, accept_proxy, send_proxy, max_connections, max_connections_per_second, retries, abort_on_close, log, dontlog_normal, dontlog_null, bandwidth, routes, spoe",
    );
}

#[test]
fn block_expected_for_sites() {
    let src = "sites: abc\n";
    one(src, "config.yaml:1:8: ожидался блок вида ключ: значение");
}

#[test]
fn empty_sites_and_no_tcp_is_rejected_at_root() {
    one(
        "sites: {}\n",
        "config.yaml:1:1: конфиг должен описывать хотя бы один сайт или tcp-listener",
    );
}

#[test]
fn acme_email_is_checked() {
    let src = "tls:\n  acme_email: ops\nsites:\n  example.com:\n    to: 10.0.0.1:8080\n";
    one(src, "config.yaml:2:15: неверный email \"ops\"");
}

#[test]
fn limits_use_size_units() {
    let src = "limits:\n  max_header: 16\nsites:\n  example.com:\n    to: 10.0.0.1:8080\n";
    one(
        src,
        "config.yaml:2:15: неверный размер \"16\" — укажите единицу: b, k, m или g, например 16k",
    );
}

#[test]
fn bare_port_in_listen_is_rejected() {
    let src = "listen:\n  http: 8080\nsites:\n  example.com:\n    to: 10.0.0.1:8080\n";
    one(
        src,
        "config.yaml:2:9: неверный адрес \"8080\" — формат: host:port, [v6]:port, :port или unix:/путь",
    );
}

#[test]
fn unsupported_value_for_scalar_field_is_reported_once() {
    let src = "sites:\n  example.com:\n    to: [10.0.0.1]\n    rate_limit: 1/x\n  a.com:\n    routes:\n      - path: v1\n        to: a:1\n";
    assert_eq!(
        errs(src),
        vec![
            "config.yaml:3:10: неверный адрес \"10.0.0.1\" — формат: host:port, [v6]:port, :port или unix:/путь".to_string(),
            "config.yaml:4:17: неверная скорость \"1/x\" — формат: 100/s per ip или 1000/m per header:x-api-key".to_string(),
            "config.yaml:7:15: путь должен начинаться с \"/\"".to_string(),
        ]
    );
}

#[test]
fn two_tcp_listeners_on_the_same_port_collide() {
    let src = "tcp:\n  - listen: \":5432\"\n    to: 10.0.0.1:5432\n  - listen: \":5432\"\n    to: 10.0.0.2:5432\n";
    one(
        src,
        "config.yaml:4:13: порт 5432 уже занят — первое объявление: 2:13",
    );
}

#[test]
fn different_specific_addresses_on_one_port_do_not_collide() {
    let src = "tcp:\n  - listen: \"127.0.0.1:5432\"\n    to: 10.0.0.1:5432\n  - listen: \"10.0.0.9:5432\"\n    to: 10.0.0.2:5432\n";
    assert_eq!(errs(src), Vec::<String>::new());
}

#[test]
fn wildcard_address_collides_with_specific_address_on_same_port() {
    let src = "tcp:\n  - listen: \"127.0.0.1:5432\"\n    to: 10.0.0.1:5432\n  - listen: \"0.0.0.0:5432\"\n    to: 10.0.0.2:5432\n";
    one(
        src,
        "config.yaml:4:13: порт 5432 уже занят — первое объявление: 2:13",
    );
}

// ---------------------------------------------------------------------------
// tcp: PROXY protocol, max_connections, retries
// ---------------------------------------------------------------------------

#[test]
fn tcp_proxy_and_limit_defaults_are_visible_in_the_model() {
    use uniproxy_config::model::ProxyProtocol;
    let src = "tcp:\n  - listen: \":5432\"\n    to: 10.0.0.1:5432\n";
    let cfg = from_yaml(src, "config.yaml").expect("valid config");
    let t = &cfg.tcp[0];
    assert!(!t.accept_proxy.is_on());
    assert_eq!(t.pool.backends[0].send_proxy, ProxyProtocol::Off);
    assert_eq!(t.max_connections, 100_000);
    assert_eq!(t.pool.retries, 3);
}

#[test]
fn tcp_proxy_and_limit_values_are_decoded() {
    use uniproxy_config::model::ProxyProtocol;
    let src = "tcp:\n  - listen: \":5432\"\n    to: 10.0.0.1:5432\n    accept_proxy: true\n    send_proxy: v2\n    max_connections: 50000\n    retries: 2\n";
    let cfg = from_yaml(src, "config.yaml").expect("valid config");
    let t = &cfg.tcp[0];
    assert!(t.accept_proxy.is_on());
    assert_eq!(t.pool.backends[0].send_proxy, ProxyProtocol::V2);
    assert_eq!(t.max_connections, 50_000);
    assert_eq!(t.pool.retries, 2);
}

#[test]
fn tcp_limit_bounds_are_inclusive() {
    let src = "tcp:\n  - listen: \":5432\"\n    to: 10.0.0.1:5432\n    max_connections: 10000000\n    retries: 10\n  - listen: \":5433\"\n    to: 10.0.0.1:5433\n    retries: 0\n";
    assert_eq!(errs(src), Vec::<String>::new());
}

#[test]
fn send_proxy_v3_is_rejected_with_allowed_values() {
    let src = "tcp:\n  - listen: \":5432\"\n    to: 10.0.0.1:5432\n    send_proxy: v3\n";
    one(
        src,
        "config.yaml:4:17: недопустимое значение \"v3\" — допустимо: off, v1, v2",
    );
}

#[test]
fn accept_proxy_yes_is_not_a_bool() {
    let src = "tcp:\n  - listen: \":5432\"\n    to: 10.0.0.1:5432\n    accept_proxy: yes\n";
    one(
        src,
        "config.yaml:4:19: ожидалось true или false — в YAML 1.2 yes, no, on и off — это строки; используйте true или false",
    );
}

#[test]
fn max_connections_zero_is_rejected() {
    let src = "tcp:\n  - listen: \":5432\"\n    to: 10.0.0.1:5432\n    max_connections: 0\n";
    one(
        src,
        "config.yaml:4:22: max_connections должен быть от 1 до 10000000: \"0\"",
    );
}

#[test]
fn max_connections_above_ten_million_is_rejected() {
    let src = "tcp:\n  - listen: \":5432\"\n    to: 10.0.0.1:5432\n    max_connections: 10000001\n";
    one(
        src,
        "config.yaml:4:22: max_connections должен быть от 1 до 10000000: \"10000001\"",
    );
}

#[test]
fn retries_eleven_is_rejected() {
    let src = "tcp:\n  - listen: \":5432\"\n    to: 10.0.0.1:5432\n    retries: 11\n";
    one(
        src,
        "config.yaml:4:14: retries должен быть от 0 до 10: \"11\"",
    );
}

#[test]
fn tcp_listener_key_hint_lists_proxy_and_limit_keys() {
    let src = "tcp:\n  - listen: \":5432\"\n    to: 10.0.0.1:5432\n    proxy: v2\n";
    one(
        src,
        "config.yaml:4:5: неизвестный ключ \"proxy\" — допустимые ключи: name, id, guid, listen, alerts, to, return, pass, balance, hash, health, timeouts, tls, backend_tls, server_socket, acls, tcp_request, tcp_response, stick, use_server, force_persist, persist, redispatch, allbackups, server_state, fullconn, persist_rdp_cookie, accept_proxy, send_proxy, max_connections, max_connections_per_second, retries, abort_on_close, log, dontlog_normal, dontlog_null, bandwidth, routes, spoe",
    );
}

#[test]
fn admin_listener_is_off_by_default_and_parsed_when_given() {
    let c = uniproxy_config::from_yaml("sites:\n  a.test:\n    to: [10.0.0.1:80]\n", "c.yaml").unwrap();
    assert_eq!(c.listen.admin, None);
    let c = uniproxy_config::from_yaml(
        "listen: { admin: \"127.0.0.1:9000\" }\nsites:\n  a.test:\n    to: [10.0.0.1:80]\n",
        "c.yaml",
    )
    .unwrap();
    assert_eq!(c.listen.admin, Some(uniproxy_config::model::Address::Ip("127.0.0.1:9000".parse().unwrap())));
}

#[test]
fn admin_port_conflicting_with_http_is_rejected() {
    let errs = uniproxy_config::from_yaml(
        "listen: { http: \":8080\", admin: \":8080\" }\nsites:\n  a.test:\n    to: [10.0.0.1:80]\n",
        "c.yaml",
    )
    .unwrap_err();
    assert!(!errs.is_empty());
}

#[test]
fn acme_ca_and_storage_are_parsed_and_validated() {
    let c = uniproxy_config::from_yaml(
        "tls: { acme_ca: \"https://acme-staging-v02.api.letsencrypt.org/directory\", storage: /var/lib/uniproxy }\nsites:\n  a.test:\n    to: [10.0.0.1:80]\n",
        "c.yaml",
    )
    .unwrap();
    assert_eq!(c.tls.acme_ca.as_deref(), Some("https://acme-staging-v02.api.letsencrypt.org/directory"));
    assert_eq!(c.tls.storage.as_deref(), Some(std::path::Path::new("/var/lib/uniproxy")));
    let errs = uniproxy_config::from_yaml(
        "tls: { acme_ca: \"http://insecure.example/dir\" }\nsites:\n  a.test:\n    to: [10.0.0.1:80]\n",
        "c.yaml",
    )
    .unwrap_err();
    assert!(errs[0].to_string().contains("каталога ACME"), "{}", errs[0]);
}

#[test]
fn site_http_mode_and_response_headers() {
    let c = uniproxy_config::from_yaml(
        "sites:\n  a.com:\n    to: [10.0.0.1:80]\n    http: serve\n    response_headers: { set: { strict-transport-security: \"max-age=31536000\" }, remove: [server] }\n",
        "c.yaml",
    )
    .unwrap();
    let s = &c.sites[0];
    assert_eq!(s.http, uniproxy_config::model::HttpMode::Serve);
    assert_eq!(s.response_headers.set, vec![("strict-transport-security".into(), "max-age=31536000".into())]);
    assert_eq!(s.response_headers.remove, vec!["server".to_string()]);
    let d = uniproxy_config::from_yaml("sites:\n  a.com:\n    to: [10.0.0.1:80]\n", "c.yaml").unwrap();
    assert_eq!(d.sites[0].http, uniproxy_config::model::HttpMode::Redirect);
    let errs = uniproxy_config::from_yaml("sites:\n  a.com:\n    to: [10.0.0.1:80]\n    http: maybe\n", "c.yaml").unwrap_err();
    assert!(errs[0].to_string().contains("redirect, serve"), "{}", errs[0]);
}

#[test]
fn route_response_headers() {
    let c = uniproxy_config::from_yaml(
        "sites:\n  a.com:\n    routes:\n      - path: /api/*\n        to: [10.0.0.1:80]\n        response_headers: { set: { cache-control: no-store } }\n",
        "c.yaml",
    )
    .unwrap();
    assert_eq!(c.sites[0].routes[0].response_headers.set, vec![("cache-control".into(), "no-store".into())]);
}

/// As in HAProxy, lines of one name are alternatives; a name without any could never hold.
#[test]
fn an_acl_may_have_several_lines() {
    let load = |acl: &str| uniproxy_config::from_yaml(&format!("sites:\n  a.com:\n    to: [10.0.0.1:80]\n    acls:\n      inside: {acl}\n      last: always_true\n"), "c.yaml");
    let c = load("[\"src 10.0.0.0/8\", \"src 192.168.0.0/16\"]").unwrap();
    let acls: Vec<_> = c.sites[0].acls.iter().map(|a| (a.name.as_str(), a.body.text.as_str())).collect();
    assert_eq!(acls, [("inside", "src 10.0.0.0/8"), ("inside", "src 192.168.0.0/16"), ("last", "always_true")]);
    let e = format!("{:?}", load("[]").unwrap_err());
    assert!(e.contains("inside") && e.contains("нет ни одного условия"), "{e}");
}

#[test]
fn rules_and_acls_keep_text_and_positions() {
    let src = "sites:\n  a.com:\n    acls:\n      internal: \"src 10.0.0.0/8\"\n    http_request:\n      - \"deny if { path_beg /admin } !internal\"\n      - \"set-header X-Real-IP %[src]\"\n    routes:\n      - path: /api/*\n        to: [10.0.0.1:80]\n        http_response:\n          - \"del-header Server\"\n";
    let c = uniproxy_config::from_yaml(src, "c.yaml").unwrap();
    let s = &c.sites[0];
    assert_eq!(s.acls[0].name, "internal");
    assert_eq!(s.acls[0].body.text, "src 10.0.0.0/8");
    assert_eq!(s.http_request.len(), 2);
    assert_eq!(s.http_request[0].text, "deny if { path_beg /admin } !internal");
    assert_eq!((s.http_request[0].file.as_str(), s.http_request[0].line), ("c.yaml", 6));
    assert_eq!(s.routes[0].http_response[0].text, "del-header Server");
    assert_eq!(s.routes[0].http_response[0].line, 12);
}

#[test]
fn rule_lists_must_be_lists_of_nonempty_strings() {
    let bad = uniproxy_config::from_yaml("sites:\n  a.com:\n    to: [10.0.0.1:80]\n    http_request: \"deny\"\n", "c.yaml").unwrap_err();
    assert!(!bad.is_empty());
    let empty = uniproxy_config::from_yaml("sites:\n  a.com:\n    to: [10.0.0.1:80]\n    http_request: [\"  \"]\n", "c.yaml").unwrap_err();
    assert!(empty[0].to_string().contains("пустое правило"), "{}", empty[0]);
    let badname = uniproxy_config::from_yaml("sites:\n  a.com:\n    to: [10.0.0.1:80]\n    acls: { \"bad name\": \"src 1.2.3.4\" }\n", "c.yaml").unwrap_err();
    assert!(badname[0].to_string().contains("имя ACL"), "{}", badname[0]);
}

#[test]
fn trusted_proxies_are_addresses_or_ranges() {
    let src = |list: &str| format!("trusted_proxies: {list}\nsites:\n  a.com:\n    to: 10.0.0.1:80\n");
    let c = from_yaml(&src("[10.0.0.0/8, 192.0.2.7, \"2001:db8::/32\"]"), "c.yaml").unwrap();
    let trusts = |ip: &str| c.trusted_proxies.has_ip(ip.parse().unwrap());
    assert!(trusts("10.255.0.1") && trusts("192.0.2.7") && trusts("2001:db8:1::1") && trusts("::ffff:10.0.0.1"));
    assert!(!trusts("11.0.0.1") && !trusts("192.0.2.8") && !trusts("2001:db9::1"));
    for (bad, why) in [
        ("[10.1.0.0/8]", "config.yaml:1:19: неверный диапазон адресов \"10.1.0.0/8\" — префикс от 0 до 32, и за ним в адресе только нули"),
        ("[10.0.0.0/33]", "config.yaml:1:19: неверный диапазон адресов \"10.0.0.0/33\" — префикс от 0 до 32, и за ним в адресе только нули"),
        ("[cdn]", "config.yaml:1:19: неверный диапазон адресов \"cdn\" — например 10.0.0.0/8, 2001:db8::/32 или 192.0.2.7"),
        ("10.0.0.0/8", "config.yaml:1:18: ожидался список — например [10.0.0.0/8, 192.0.2.7]"),
    ] {
        one(&src(bad), why);
    }
}

#[test]
fn a_star_alone_is_the_site_for_all_other_hosts() {
    let c = from_yaml("sites:\n  a.com:\n    to: 10.0.0.1:80\n  \"*\":\n    tls: off\n    to: 10.0.0.2:80\n", "c.yaml").unwrap();
    assert_eq!(c.sites[1].host, "*");
    assert!(from_yaml("sites:\n  \"a.*\":\n    to: 10.0.0.1:80\n", "c.yaml").is_err());
}

#[test]
fn swapped_letters_count_as_one_mistake() {
    one("sites:\n  a.com:\n    tsl: off\n    to: 10.0.0.1:80\n", "config.yaml:3:5: неизвестный ключ \"tsl\" — может быть, \"tls\"?");
}
