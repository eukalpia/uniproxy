//! Секции `resolvers`, `resolve-*`, `init-addr` и `server-template`: блок `dns` целиком,
//! сопоставление имён с секциями и диагностики с номерами строк.

use crate::common;
use common::*;
use uniproxy_import::Severity;

/// Строки блока `dns:` от заголовка до следующей строки верхнего уровня.
fn dns_block(yaml: &str) -> String {
    let mut out = Vec::new();
    let mut inside = false;
    for line in yaml.lines() {
        if line == "dns:" {
            inside = true;
        } else if inside && !line.starts_with(' ') {
            break;
        }
        if inside {
            out.push(line);
        }
    }
    assert!(inside, "нет блока dns в YAML:\n{yaml}");
    out.join("\n") + "\n"
}

/// YAML без ошибок; он обязан загружаться `from_yaml` (это проверяет `ok`).
fn yaml(src: &str) -> String {
    let _ = ok(src);
    conv(src).yaml.expect("при отсутствии ошибок YAML должен быть")
}

fn diags(src: &str) -> Vec<uniproxy_import::Diagnostic> {
    conv(src).diagnostics
}

const FRONT: &str = "frontend web\n  bind :8080\n  mode http\n  default_backend app\n";

fn with_backend(lines: &str) -> String {
    format!("{FRONT}backend app\n  mode http\n{lines}")
}

#[test]
fn one_section_becomes_the_main_block_without_zones() {
    let src = "resolvers mydns\n\
               \x20 nameserver dns1 10.0.0.2\n\
               \x20 nameserver dns2 10.0.0.3:5353\n\
               frontend web\n\
               \x20 bind :8080\n\
               \x20 mode http\n\
               \x20 default_backend app\n\
               backend app\n\
               \x20 mode http\n\
               \x20 server a1 app.example.com:80 check resolvers mydns\n\
               \x20 server a2 other.example.com:80 check resolvers mydns\n";
    let y = yaml(src);
    assert_eq!(
        dns_block(&y),
        "dns:\n\
         \x20 servers: [\"10.0.0.2:53\", \"10.0.0.3:5353\"]\n\
         \x20 every: \"1s\"\n\
         \x20 timeout: \"1s\"\n\
         \x20 attempts: 3\n\
         \x20 prefer: ipv6\n\
         \x20 packet_size: 1232\n\
         \x20 hold: {nx: \"30s\", refused: \"30s\", timeout: \"30s\", other: \"30s\"}\n"
    );
    assert!(!y.contains("zones:"), "{y}");
}

#[test]
fn two_sections_the_most_used_is_main_and_each_name_of_the_other_is_a_zone() {
    let src = "resolvers consul\n\
               \x20 nameserver c1 127.0.0.1:8600\n\
               resolvers corp\n\
               \x20 nameserver k1 10.1.0.2\n\
               frontend web\n\
               \x20 bind :8080\n\
               \x20 mode http\n\
               \x20 default_backend app\n\
               backend app\n\
               \x20 mode http\n\
               \x20 server a1 a.consul:80 check resolvers consul\n\
               \x20 server a2 a.consul:81 check resolvers consul\n\
               \x20 server b1 b.corp.example:80 check resolvers corp resolve-prefer ipv4 resolve-net 10.0.0.0/8\n\
               \x20 server c1 plain.example:80 check\n";
    let y = yaml(src);
    assert_eq!(
        dns_block(&y),
        "dns:\n\
         \x20 servers: [\"127.0.0.1:8600\"]\n\
         \x20 every: \"1s\"\n\
         \x20 timeout: \"1s\"\n\
         \x20 attempts: 3\n\
         \x20 prefer: ipv6\n\
         \x20 packet_size: 1232\n\
         \x20 hold: {nx: \"30s\", refused: \"30s\", timeout: \"30s\", other: \"30s\"}\n\
         \x20 zones:\n\
         \x20   \"b.corp.example\":\n\
         \x20     servers: [\"10.1.0.2:53\"]\n\
         \x20     every: \"1s\"\n\
         \x20     timeout: \"1s\"\n\
         \x20     attempts: 3\n\
         \x20     prefer: ipv4\n\
         \x20     networks: [\"10.0.0.0/8\"]\n\
         \x20     packet_size: 1232\n\
         \x20     hold: {nx: \"30s\", refused: \"30s\", timeout: \"30s\", other: \"30s\"}\n\
         \x20   \"plain.example\":\n\
         \x20     servers: \"system\"\n\
         \x20     every: \"10s\"\n\
         \x20     timeout: \"1s\"\n\
         \x20     attempts: 3\n\
         \x20     prefer: ipv6\n\
         \x20     packet_size: 1232\n\
         \x20     hold: {nx: \"forever\", refused: \"forever\", timeout: \"forever\", other: \"forever\"}\n"
    );
}

#[test]
fn name_without_resolvers_next_to_one_with_is_a_system_zone() {
    let src = with_backend(
        "\x20 server a1 app.example.com:80 check resolvers mydns\n\
         \x20 server s1 static.example.com:80 check\n\
         resolvers mydns\n\
         \x20 nameserver d1 10.0.0.2\n",
    );
    let y = yaml(&src);
    assert!(
        dns_block(&y).ends_with("  zones:\n    \"static.example.com\":\n      servers: \"system\"\n      every: \"10s\"\n      timeout: \"1s\"\n      attempts: 3\n      prefer: ipv6\n      packet_size: 1232\n      hold: {nx: \"forever\", refused: \"forever\", timeout: \"forever\", other: \"forever\"}\n"),
        "{}",
        dns_block(&y)
    );
}

#[test]
fn same_name_with_two_sections_is_error_at_the_second_server() {
    let src = "resolvers a\n\
               \x20 nameserver n1 10.0.0.2\n\
               resolvers b\n\
               \x20 nameserver n2 10.0.0.3\n\
               frontend web\n\
               \x20 bind :8080\n\
               \x20 mode http\n\
               \x20 default_backend app\n\
               backend app\n\
               \x20 mode http\n\
               \x20 server a1 app.example.com:80 check resolvers a\n\
               \x20 server a2 app.example.com:81 check resolvers b\n";
    let d = fail(src);
    assert!(has_error(&d, 12, "app.example.com"), "{d:#?}");
}

#[test]
fn same_name_with_and_without_resolvers_is_error() {
    let src = with_backend(
        "\x20 server a1 app.example.com:80 check resolvers mydns\n\
         \x20 server a2 app.example.com:81 check\n\
         resolvers mydns\n\
         \x20 nameserver d1 10.0.0.2\n",
    );
    let d = fail(&src);
    assert!(has_error(&d, 8, "app.example.com"), "{d:#?}");
}

#[test]
fn hold_and_timeouts_with_units_and_limits() {
    let src = "resolvers r\n\
               \x20 nameserver d1 10.0.0.2\n\
               \x20 accepted_payload_size 9000\n\
               \x20 resolve_retries 20\n\
               \x20 timeout retry 500ms\n\
               \x20 hold nx 1m\n\
               \x20 hold refused 2000\n\
               \x20 hold obsolete 3s\n\
               \x20 hold valid 20s\n\
               \x20 timeout resolve 7s\n\
               frontend web\n\
               \x20 bind :8080\n\
               \x20 mode http\n\
               \x20 default_backend app\n\
               backend app\n\
               \x20 mode http\n\
               \x20 server a1 app.example.com:80 check resolvers r\n";
    let d = conv(src).diagnostics;
    assert!(has_warning(&d, 3, "8192"), "{d:#?}");
    assert!(has_warning(&d, 4, "10"), "{d:#?}");
    let y = yaml(src);
    assert_eq!(
        dns_block(&y),
        "dns:\n\
         \x20 servers: [\"10.0.0.2:53\"]\n\
         \x20 every: \"7s\"\n\
         \x20 timeout: \"500ms\"\n\
         \x20 attempts: 10\n\
         \x20 prefer: ipv6\n\
         \x20 packet_size: 8192\n\
         \x20 hold: {nx: \"1m\", refused: \"2s\", timeout: \"30s\", other: \"30s\", obsolete: \"3s\", valid: \"20s\"}\n"
    );
}

#[test]
fn server_template_count_range_and_srv_are_replicas() {
    let src = with_backend(
        "\x20 server-template app 3 app.example.com:8080 check\n\
         \x20 server-template web 2-4 web.example.com:80 check\n\
         \x20 server-template api 5 _http._tcp.app.consul check\n",
    );
    let y = yaml(&src);
    let to = "        to: [{addr: \"app.example.com:8080\", weight: 1, backup: false, replicas: 3}, \
              {addr: \"web.example.com:80\", weight: 1, backup: false, replicas: 3}, \
              {addr: \"_http._tcp.app.consul\", weight: 1, backup: false, replicas: 5}]";
    assert!(y.lines().any(|l| l == to), "{y}");
    let d = diags(&src);
    assert!(has_warning(&d, 7, "имена мест"), "{d:#?}");
}

#[test]
fn server_template_errors_have_their_line() {
    for (line_src, needle) in [
        ("server-template app 0 app.example.com:80", "число мест"),
        ("server-template app 1-2000 app.example.com:80", "больше 1000"),
        ("server-template app 3 10.0.0.1:80", "одно место"),
        ("server-template app 3 app.example.com", "нет порта"),
        ("server-template _http 2 _http._tcp.app.consul:80", "порт у SRV"),
        ("server-template app 3 app.example.com:80 from base", "from"),
    ] {
        let d = fail(&with_backend(&format!("  {line_src}\n")));
        assert!(has_error(&d, 7, needle), "{line_src}: {d:#?}");
    }
}

#[test]
fn unsupported_resolver_parts_are_diagnosed_with_their_line() {
    let base = |body: &str| format!("resolvers r\n{body}frontend web\n  bind :8080\n  mode http\n  default_backend app\nbackend app\n  mode http\n  server a1 app.example.com:80 check resolvers r\n");
    let d = fail(&base("  nameserver d1 tcp@10.0.0.2\n"));
    assert!(has_error(&d, 2, "tcp@"), "{d:#?}");
    let d = fail(&base("  nameserver d1 dns.example.com\n"));
    assert!(has_error(&d, 2, "IP"), "{d:#?}");
    let d = fail(&base("  nameserver d1 10.0.0.2\n  nameserver d1 10.0.0.3\n"));
    assert!(has_error(&d, 3, "уже используется"), "{d:#?}");
    let d = fail(&base("  nameserver d1 10.0.0.2 maxconn 5\n  parse-resolv-conf 1\n"));
    assert!(has_warning(&d, 2, "параметры nameserver"), "{d:#?}");
    assert!(has_error(&d, 3, "parse-resolv-conf"), "{d:#?}");
    let d = fail(&base("  nameserver d1 10.0.0.2\n  timeout bogus 1s\n  hold sometimes 1s\n  accepted_payload_size 100\n  resolve_retries 0\n"));
    assert!(has_error(&d, 3, "timeout"), "{d:#?}");
    assert!(has_error(&d, 4, "hold"), "{d:#?}");
    assert!(has_error(&d, 5, "512"), "{d:#?}");
    assert!(has_error(&d, 6, "ни одного"), "{d:#?}");
    let d = fail(&base("  nameserver d1 10.0.0.2\n  timeout resolve 0\n  timeout retry 0\n"));
    assert!(has_error(&d, 3, "timeout resolve"), "{d:#?}");
    assert!(has_error(&d, 4, "нулевая"), "{d:#?}");
    let d = fail(&base("  nameserver d1 10.0.0.2\n  hold valid x\n  mode tcp\n"));
    assert!(has_error(&d, 3, "hold valid"), "{d:#?}");
    assert!(has_error(&d, 4, "не поддерживается"), "{d:#?}");
}

#[test]
fn server_resolution_params_are_checked_with_their_line() {
    let src = "resolvers r\n\
               \x20 nameserver d1 10.0.0.2\n\
               frontend web\n\
               \x20 bind :8080\n\
               \x20 mode http\n\
               \x20 default_backend app\n\
               backend app\n\
               \x20 mode http\n\
               \x20 default-server init-addr last,none\n\
               \x20 server a1 app.example.com:80 check resolvers r resolve-opts allow-dup-ip\n\
               \x20 server a2 app.example.com:81 check resolvers r resolve-opts ignore-weight,prevent-dup-ip\n\
               \x20 server a3 app.example.com:82 check resolvers r resolve-prefer ipv5\n\
               \x20 server a4 app.example.com:83 check resolvers r resolve-net 10.1.0.0/8\n\
               \x20 server a5 app.example.com:84 check resolvers r resolve-opts bogus\n\
               \x20 server a6 10.0.0.6:80 check init-addr 10.0.0.1\n\
               \x20 server a7 10.0.0.7:80 check resolvers r init-addr libc\n\
               \x20 server a8 10.0.0.8:80 check resolvers gone\n";
    let d = fail(src);
    assert!(has_error(&d, 12, "ipv5"), "{d:#?}");
    assert!(has_error(&d, 14, "bogus"), "{d:#?}");
    assert!(has_error(&d, 17, "gone"), "{d:#?}");
    assert!(has_error(&d, 13, "10.1.0.0/8"), "{d:#?}");
    assert!(!d.iter().any(|x| [10, 11].contains(&x.line)), "{d:#?}");
    assert!(d.iter().any(|x| x.line == 15 && x.severity == Severity::Warning), "{d:#?}");
}

#[test]
fn init_addr_without_none_is_a_warning_and_last_is_named() {
    let src = with_backend(
        "\x20 server a1 app.example.com:80 check init-addr last,libc\n\
         \x20 server a2 app.example.com:81 check init-addr none\n",
    );
    let (_, d) = ok(&src);
    assert!(has_warning(&d, 7, "last"), "{d:#?}");
    assert!(has_warning(&d, 7, "без none"), "{d:#?}");
    assert!(!d.iter().any(|x| x.line == 8), "init-addr none молча: {d:#?}");
}

#[test]
fn resolvers_section_that_nobody_uses_is_a_warning() {
    let src = with_backend("  server a1 10.0.0.1:80\nresolvers unused\n  nameserver d1 10.0.0.2\n");
    let (_, d) = ok(&src);
    assert!(has_warning(&d, 8, "не используется"), "{d:#?}");
}

#[test]
fn hold_obsolete_zero_is_written_as_the_default_and_not_as_a_zone() {
    let src = with_backend(
        "\x20 server a1 app.example.com:80 check resolvers r\n\
         resolvers r\n\
         \x20 nameserver d1 10.0.0.2\n\
         \x20 hold obsolete 0\n",
    );
    let (cfg, d) = ok(&src);
    assert!(d.iter().all(|x| x.severity == Severity::Warning), "{d:#?}");
    assert_eq!(cfg.dns.main.hold.obsolete, std::time::Duration::ZERO);
    assert!(!conv(&src).yaml.unwrap_or_default().contains("obsolete"));
}

#[test]
fn dns_accept_family_is_of_the_whole_process() {
    use uniproxy_config::model::AcceptFamily;
    let of = |line: &str| {
        let src = format!("global\n    {line}\nlisten web\n    mode http\n    bind :8080\n    server s1 app.internal:80\n");
        ok(&src).0.dns.accept
    };
    assert_eq!((of("dns-accept-family ipv4"), of("dns-accept-family auto"), of("dns-accept-family ipv6,ipv4")), (AcceptFamily::Ipv4, AcceptFamily::Auto, AcceptFamily::Both));
    assert!(fail("global\n    dns-accept-family ipv5\n").iter().any(|d| d.message.contains("dns-accept-family")));
}

/// What a server says of its name is in the block `dns` if that is the same for all, and with the server otherwise.
#[test]
fn a_server_says_itself_what_differs_from_the_block() {
    use uniproxy_config::model::{Action, Distinct, IpFamily};
    let wishes = |servers: &str| {
        let (cfg, d) = ok(&format!("resolvers r\n  nameserver d1 10.0.0.2\n{}", with_backend(servers)));
        assert!(d.iter().all(|x| x.severity != Severity::Error), "{d:#?}");
        let Action::Proxy(p) = &cfg.sites[0].routes[0].action else { panic!("no proxy") };
        (cfg.dns.main.clone(), p.backends.iter().map(|b| b.resolve.as_deref().cloned()).collect::<Vec<_>>())
    };
    let (main, of) = wishes("  server a one.test:80 resolvers r resolve-prefer ipv4 resolve-net 10.0.0.0/8\n  server b two.test:80 resolvers r resolve-prefer ipv4 resolve-net 10.0.0.0/8\n");
    assert_eq!((main.prefer, main.networks.len()), (IpFamily::V4, 1));
    assert_eq!(of, [None, None]);

    let (main, of) = wishes("  server a one.test:80 resolvers r\n  server b two.test:80 resolvers r resolve-prefer ipv4 resolve-net 10.0.0.0/8,192.168.0.0/16\n");
    assert_eq!((main.prefer, main.networks.len()), (IpFamily::V6, 0));
    assert_eq!(of[0], None);
    let b = of[1].as_ref().unwrap();
    assert_eq!((b.prefer, b.networks.as_ref().map(Vec::len), b.distinct), (Some(IpFamily::V4), Some(2), Distinct::No));
}

/// HAProxy keeps the addresses of servers of one name apart, unless it is told not to; without `resolvers`
/// it does not look.
#[test]
fn servers_of_one_name_have_different_addresses() {
    use uniproxy_config::model::{Action, Distinct};
    let distinct = |params: &str| {
        let servers = format!("  server a app.test:80 {params}\n  server b app.test:81 {params}\n  server c other.test:80 {params}\n");
        let (cfg, _) = ok(&format!("resolvers r\n  nameserver d1 10.0.0.2\n{}", with_backend(&servers)));
        let Action::Proxy(p) = &cfg.sites[0].routes[0].action else { panic!("no proxy") };
        p.backends.iter().map(|b| b.resolve.as_deref().map_or(Distinct::No, |r| r.distinct)).collect::<Vec<_>>()
    };
    assert_eq!(distinct("resolvers r"), [Distinct::Always, Distinct::Always, Distinct::No]);
    assert_eq!(distinct("resolvers r resolve-opts prevent-dup-ip"), [Distinct::Always, Distinct::Always, Distinct::No]);
    assert_eq!(distinct("resolvers r resolve-opts allow-dup-ip"), [Distinct::Prefer, Distinct::Prefer, Distinct::No]);
    assert_eq!(distinct(""), [Distinct::No; 3]);
}

#[test]
fn the_weights_of_srv_records_may_be_ignored() {
    let of = |params: &str| {
        let (cfg, _) = ok(&format!("resolvers r\n  nameserver d1 10.0.0.2\n{}", with_backend(&format!("  server-template s 3 _http._tcp.app.test resolvers r {params}\n"))));
        let uniproxy_config::model::Action::Proxy(p) = &cfg.sites[0].routes[0].action else { panic!("no proxy") };
        p.backends[0].resolve.as_deref().is_some_and(|r| r.ignore_weight)
    };
    assert!(of("resolve-opts ignore-weight") && !of(""));
}
