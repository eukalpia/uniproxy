//! `monitor-uri` and `monitor fail` become the first rules of the site.

use crate::common;
use common::*;

fn web(extra: &str) -> String {
    format!(
        "frontend web\n\
         \x20   bind :80\n\
         \x20   mode http\n\
         {extra}\
         \x20   default_backend app\n\
         backend app\n\
         \x20   mode http\n\
         \x20   server s1 10.0.0.1:8080\n"
    )
}

fn rules(src: &str) -> Vec<String> {
    let (cfg, _) = ok(src);
    site(&cfg, "*").http_request.iter().map(|r| format!("{r:?}")).collect()
}

#[test]
fn monitor_uri_is_answered_before_the_other_rules() {
    let got = rules(&web("    http-request deny if { src 10.0.0.0/8 }\n    monitor-uri /health\n"));
    assert_eq!(got.len(), 2, "{got:#?}");
    assert!(got[0].contains("status 200") && got[0].contains("{ pathq -m str /health }"), "{got:#?}");
    assert!(got[1].contains("deny"), "{got:#?}");
}

#[test]
fn monitor_fail_answers_503_for_each_alternative_of_its_condition() {
    let got = rules(&web("    acl dead nbsrv(app) lt 1\n    acl off path /off\n    monitor-uri /health\n    monitor fail if dead || off\n"));
    assert_eq!(got.len(), 3, "{got:#?}");
    assert!(got[0].contains("status 503") && got[0].contains("{ pathq -m str /health } dead"), "{got:#?}");
    assert!(got[1].contains("status 503") && got[1].contains("{ pathq -m str /health } off"), "{got:#?}");
    assert!(got[2].contains("status 200"), "{got:#?}");
}

#[test]
fn monitor_fail_unless_answers_503_when_the_condition_does_not_hold() {
    let got = rules(&web("    acl alive nbsrv(app) ge 1\n    monitor-uri /health\n    monitor fail unless alive\n"));
    assert_eq!(got.len(), 2, "{got:#?}");
    assert!(got[0].contains("status 200") && got[0].contains("alive"), "{got:#?}");
    assert!(got[1].contains("status 503") && !got[1].contains("alive"), "{got:#?}");
}

#[test]
fn what_cannot_be_said_about_a_monitor_is_told_with_its_line() {
    let d = fail(&web("    monitor-uri \"/a b\"\n"));
    assert!(has_error(&d, 4, "monitor-uri"), "{d:#?}");
    let d = fail(&web("    monitor-uri /h\n    monitor fail unless TRUE\n    monitor fail unless FALSE\n"));
    assert!(has_error(&d, 6, "monitor fail unless"), "{d:#?}");
    let (_, d) = ok(&web("    monitor fail if TRUE\n"));
    assert!(has_warning(&d, 4, "без monitor-uri"), "{d:#?}");
}

#[test]
fn anonkey_and_the_refusal_of_privileged_ports_are_carried() {
    let src = format!("global\n    anonkey 4294967295\n    harden.reject-privileged-ports.tcp on\n{}", web(""));
    let (cfg, _) = ok(&src);
    assert_eq!(cfg.run.anon_key, u32::MAX);
    let rules = format!("{cfg:?}");
    assert!(rules.contains("reject if { src_port lt 1024 }"), "{rules}");
    let (cfg, _) = ok(&format!("global\n    harden.reject-privileged-ports.tcp off\n{}", web("")));
    assert!(!format!("{cfg:?}").contains("src_port lt 1024"));
    let d = fail(&format!("global\n    anonkey many\n{}", web("")));
    assert!(has_error(&d, 2, "anonkey"), "{d:#?}");
}

#[test]
fn quic_does_not_talk_to_privileged_ports_unless_the_line_says_so() {
    let quic = |global: &str| {
        format!("{global}{}", web("    bind :443 ssl crt /etc/a.pem\n    bind quic4@:443 ssl crt /etc/a.pem alpn h3\n"))
    };
    for global in ["global\n    harden.reject-privileged-ports.quic on\n", ""] {
        let (cfg, _) = ok(&quic(global));
        assert!(format!("{cfg:?}").contains("dgram-drop if { src_port lt 1024 }"), "{global}");
    }
    let (cfg, _) = ok(&quic("global\n    harden.reject-privileged-ports.quic off\n"));
    assert!(!format!("{cfg:?}").contains("src_port lt 1024"));
    let (cfg, _) = ok(&web("    bind :443 ssl crt /etc/a.pem\n"));
    assert!(!format!("{cfg:?}").contains("src_port lt 1024"), "TCP asks for it");
}

#[test]
fn h1_case_adjust_is_turned_on_by_its_options() {
    let dir = std::env::temp_dir().join(format!("uniproxy-h1-case-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let list = dir.join("names");
    std::fs::write(&list, "# comment\n\nx-api-token X-API-Token\n").unwrap();
    let global = format!("global\n    h1-case-adjust content-length Content-Length\n    h1-case-adjust-file {}\n", list.display());
    let src = format!("{global}{}    option h1-case-adjust-bogus-server\n", web("    option h1-case-adjust-bogus-client\n"));
    let (cfg, _) = ok(&src);
    let options = &site(&cfg, "*").options;
    assert_eq!(options.h1_case_client, ["Content-Length", "X-API-Token"]);
    assert_eq!(options.h1_case_server, options.h1_case_client);
    let (cfg, _) = ok(&format!("{global}{}", web("")));
    assert!(site(&cfg, "*").options.h1_case_client.is_empty(), "without the options nothing changes");
    std::fs::write(&list, "X-Api x-api\n").unwrap();
    let d = fail(&src);
    assert!(has_error(&d, 3, "нижнем регистре"), "{d:#?}");
    std::fs::remove_dir_all(&dir).ok();
    let d = fail(&format!("global\n    h1-case-adjust a-b A-C\n{}", web("")));
    assert!(has_error(&d, 2, "только регистром"), "{d:#?}");
}

#[test]
fn how_the_process_starts_is_carried() {
    use std::time::Duration;
    let src = format!("global\n    quiet\n    zero-warning\n    warn-blocked-traffic-after 50\n    tune.renice.runtime 5\n    tune.renice.startup 10\n    tune.renice.startup 12\n{}", web(""));
    let run = ok(&src).0.run;
    assert!(run.quiet && run.zero_warning);
    assert_eq!((run.warn_blocked_after, run.nice, run.nice_at_start), (Some(Duration::from_millis(50)), Some(5), Some(12)));
    for (line, needle) in [("warn-blocked-traffic-after 2s", "от 1 до 1000"), ("tune.renice.runtime 20", "от -20 до 19"), ("quiet yes", "без аргументов")] {
        assert!(has_error(&fail(&format!("global\n    {line}\n{}", web(""))), 2, needle), "{line}");
    }
}

#[test]
fn limits_of_the_process_and_its_api_are_carried() {
    let of = |lines: &str| ok(&format!("global\n{lines}{}", web(""))).0;
    assert_eq!(of("    on-unreliable-rules warn\n").run.unreliable_rules, uniproxy_config::model::UnreliableRules::Warn);
    let cfg = of("    pp2-never-send-local\n    tune.cli.max-payload-size 1m\n    tune.max-checks-per-thread 20\n");
    assert_eq!((cfg.run.proxy_v2_never_local, cfg.api.max_payload.0, cfg.limits.max_checks), (true, 1 << 20, 20));
    let cfg = of("    jwt.decrypt_alg_list ALL:!dir\n    jwt.decrypt_enc_list A256GCM\n");
    assert_eq!(cfg.run.jwt_decrypt_alg.unwrap(), ["A128KW", "A192KW", "A256KW", "A128GCMKW", "A256GCMKW"]);
    assert_eq!(cfg.run.jwt_decrypt_enc.unwrap(), ["A256GCM"]);
    let (_, told) = ok(&format!("global\n    tune.stick-counters 12\n{}", web("")));
    assert!(!told.iter().any(|d| d.message.contains("stick-counters")), "{told:?}");
    assert!(has_error(&fail(&format!("global\n    tune.stick-counters 101\n{}", web(""))), 2, "от 0 до 100"));
    // An algorithm that is not managed here is told of, and nothing else is let in for it.
    let (cfg, told) = ok(&format!("global\n    jwt.decrypt_alg_list ECDH-ES:dir\n{}", web("")));
    assert_eq!(cfg.run.jwt_decrypt_alg.unwrap(), ["dir"]);
    assert!(has_warning(&told, 2, "ECDH-ES"), "{told:?}");
    assert!(has_error(&fail(&format!("global\n    jwt.decrypt_alg_list ECDH-ES\n{}", web(""))), 2, "ни одного"));
}

#[test]
fn the_secret_of_a_cluster_and_bodies_of_http10_are_carried() {
    let of = |lines: &str| ok(&format!("global\n    {lines}\n{}", web(""))).0;
    assert_eq!(of("cluster-secret 0123456789abcdef").run.cluster_secret.unwrap().0, "0123456789abcdef");
    assert!(of("h1-accept-payload-with-any-method").limits.http10_payload);
    assert_eq!(of("tune.streams-elasticity 1000").limits.streams_elasticity, 1000);
    assert!(has_error(&fail(&format!("global\n    tune.streams-elasticity 50\n{}", web(""))), 2, "от 100"));
    assert!(has_error(&fail(&format!("global\n    cluster-secret short\n{}", web(""))), 2, "16 символов"));
}

/// HAProxy compresses with this level wherever it compresses; without it our own stays.
#[test]
fn the_level_of_compression_goes_to_the_sites() {
    let of = |line: &str| ok(&format!("global\n    nbthread 1\n{line}{}", web("    compression algo gzip\n"))).0.sites[0].compress.as_ref().unwrap().level;
    assert_eq!((of(""), of("    tune.comp.maxlevel 3\n")), (None, Some(3)));
    assert!(has_error(&fail(&format!("global\n    tune.comp.maxlevel 10\n{}", web(""))), 2, "от 1 до 9"));
}

/// Each alternative is one for the probe only: `||` binds less than what joins it to the path.
#[test]
fn monitor_fail_unless_with_alternatives_answers_nobody_but_the_probe() {
    let (cfg, _) = ok(&web("    acl a nbsrv(app) ge 1\n    acl b nbsrv(app) ge 2\n    monitor-uri /health\n    monitor fail unless a || b OR { path /a or /b }\n"));
    let conditions: Vec<&str> = site(&cfg, "*").http_request.iter().filter_map(|r| Some(r.text.split_once("</html>\" ")?.1)).collect();
    let probe = "if { pathq -m str /health }";
    assert_eq!(conditions, [format!("{probe} a"), format!("{probe} b"), format!("{probe} {{ path /a or /b }}"), probe.to_string()]);
}
