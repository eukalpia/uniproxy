//! Инварианты: нет паники на любом входе, детерминизм, примеры HAProxy не падают.

use crate::common;
use common::*;
use proptest::prelude::*;
use std::path::Path;

#[test]
fn conversion_is_deterministic() {
    let a = conv(include_str!("golden/site.cfg"));
    let b = conv(include_str!("golden/site.cfg"));
    assert_eq!(a, b);
}

#[test]
fn every_haproxy_example_config_converts_without_panic() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../reference/haproxy/examples");
    let mut seen = 0;
    for entry in std::fs::read_dir(&dir).expect("reference/haproxy/examples должен существовать")
    {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("cfg") {
            continue;
        }
        seen += 1;
        let src = std::fs::read_to_string(&path).unwrap_or_default();
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let c = uniproxy_import::convert(&src, &name, path.parent());
        if let Some(yaml) = &c.yaml {
            assert!(
                uniproxy_config::from_yaml(yaml, "uniproxy.yaml").is_ok(),
                "{name}: выданный YAML не загрузился"
            );
        }
    }
    assert!(
        seen >= 10,
        "ожидалось не меньше 10 примеров, найдено {seen}"
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]
    #[test]
    fn arbitrary_text_never_panics(src in "[ -~\n\t]{0,400}") {
        let c = uniproxy_import::convert(&src, "fuzz.cfg", None);
        let own = c.diagnostics.iter().find(|d| d.message.starts_with(uniproxy_import::OWN_BUG));
        prop_assert!(own.is_none(), "{own:?}");
        if let Some(yaml) = c.yaml {
            prop_assert!(uniproxy_config::from_yaml(&yaml, "uniproxy.yaml").is_ok());
        }
    }
}

const VOCAB: &[&str] = &[
    "global",
    "defaults",
    "frontend web",
    "backend app",
    "listen l",
    "mode http",
    "mode tcp",
    "bind :80",
    "bind :443 ssl crt /x.pem",
    "bind 10.0.0.1:5432 accept-proxy",
    "default_backend app",
    "use_backend app if h",
    "use_backend app if h || g",
    "acl h hdr(host) -i a.example.com",
    "acl g path_beg /api",
    "acl x sc_http_req_rate(0) gt 9",
    "server s1 10.0.0.1:8080 check",
    "server s2 \"10.0.0.2:8080\" weight 3 backup",
    "balance roundrobin",
    "balance hdr(x)",
    "timeout connect 3s",
    "timeout server 1m",
    "timeout http-request 5s",
    "option httpchk GET /h",
    "http-check send meth GET uri /x",
    "http-request set-header X-A b",
    "http-request del-header Server",
    "http-request redirect location https://e.example.com/ code 301 if h",
    "stick-table type ip size 1m store http_req_rate(10s)",
    "http-request track-sc0 src",
    "http-request deny if { sc_http_req_rate(0) gt 5 }",
    "tcp-request content reject",
    "option forwardfor",
    "log global",
    "no option httpchk",
    "maxconn 100",
    "retries 2",
    "cookie SRV insert indirect nocache maxidle 30m",
    "cookie SRV rewrite dynamic",
    "dynamic-cookie-key k1",
    "option persist",
    "option redispatch",
    "option redispatch -1",
    "option allbackups",
    "option prefer-last-server",
    "force-persist if h",
    "ignore-persist unless g",
    "use-server s1 if h",
    "retry-on conn-failure 503 empty-response",
    "fullconn 100",
    "server s3 10.0.0.3:8080 check cookie c3 minconn 5 maxconn 9 fastinter 1s init-state up",
    "server s4 10.0.0.4:8080 check agent-check agent-port 9999 observe layer7 error-limit 4 on-error mark-down",
    "server s5 10.0.0.5:8080 check pool-max-conn 4 pool-purge-delay 10s",
    "option redis-check",
    "option smtpchk",
    "option log-health-checks",
    "http-check expect status 200-399",
    "http-check expect ! rstring ^x",
    "http-check disable-on-404",
    "tcp-check connect",
    "tcp-check send \"PING\\r\\n\"",
    "tcp-check expect string +PONG",
    "log 127.0.0.1:514 local0",
    "log-tag mytag",
    "log-format \"%ci %ST\"",
    "option httplog",
    "option httpslog",
    "option dontlog-normal",
    "option originalto",
    "option forwarded proto",
    "option http-server-close",
    "http-restrict-req-hdr-names delete",
    "http-send-name-header X-Srv",
    "capture request header user-agent len 64",
    "unique-id-format %[uuid]",
    "unique-id-header X-Id",
    "http-after-response set-header X-A b",
    "errorfile 503 /x.http",
    "errorloc 404 /missing",
    "resolvers r\n  nameserver d1 10.0.0.2:53\n  nameserver d2 tcp@10.0.0.3\n  hold valid 10s\n  timeout resolve 1s",
    "server-template app 1-3 app.example.com:8080 check resolvers r resolve-prefer ipv6",
    "server-template _http _http._tcp.app.consul 4",
    "server s6 app.example.com:80 init-addr last,none resolve-net 10.0.0.0/8 resolve-opts allow-dup-ip",
    "bind :8081 backlog 128 defer-accept tfo transparent tcp-ut 30s",
    "bind :8444 ssl crt /x.pem verify optional ca-file /ca.pem ssl-min-ver TLSv1.3",
    "timeout queue 1s",
    "timeout tarpit 2s",
    "timeout tunnel 1m",
    "use_backend %[req.hdr(host),lower,map(missing.map)]",
    "{ oops",
    "}",
    "||",
    "!h",
    "frob 1 2",
];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    /// Структурный фаззинг: случайные строки из словаря HAProxy-директив. Выдаёт ли импортёр
    /// YAML, который проходит `from_yaml`, — проверяется, паники быть не должно.
    #[test]
    fn structured_random_configs_never_panic_and_output_always_loads(
        lines in proptest::collection::vec((0..VOCAB.len(), 0..VOCAB.len(), 0usize..3), 1..40)
    ) {
        let mut src = String::new();
        for (a, b, indent) in lines {
            src.push_str(&"    ".repeat(indent));
            src.push_str(VOCAB[a]);
            if a % 3 == 0 {
                src.push(' ');
                src.push_str(VOCAB[b]);
            }
            src.push('\n');
        }
        let c = uniproxy_import::convert(&src, "fuzz.cfg", None);
        let own = c.diagnostics.iter().find(|d| d.message.starts_with(uniproxy_import::OWN_BUG));
        prop_assert!(own.is_none(), "{own:?}");
        if let Some(yaml) = c.yaml {
            prop_assert!(uniproxy_config::from_yaml(&yaml, "uniproxy.yaml").is_ok());
        }
    }
}
