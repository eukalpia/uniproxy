//! Decoding and validation of `spoe` engines and `spoe: [engine]` attachments.

use std::time::Duration;

use uniproxy_config::from_yaml;
use uniproxy_config::model::{Address, CheckKind, SpoeEngine, SpoeEvent};

fn load(src: &str) -> uniproxy_config::Config {
    from_yaml(src, "config.yaml").unwrap_or_else(|e| panic!("unexpected error: {e:?}"))
}

fn errors(src: &str) -> Vec<String> {
    from_yaml(src, "config.yaml")
        .expect_err("expected config error")
        .into_iter()
        .map(|e| e.to_string())
        .collect()
}

#[test]
fn full_engine_and_defaults() {
    let cfg = load(
        r#"
spoe:
  iprep:
    to:
      - 127.0.0.1:12345
      - unix:/run/spoa.sock
    timeouts:
      hello: 2s
      idle: 45s
      processing: 15ms
    max_frame_size: 8192
    max_waiting_frames: 64
    pipelining: false
    continue_on_error: true
    force_set_var: true
    set_on_error: err_code
    set_process_time: ptime
    set_total_time: ttime
    register_var_names:
      - ip_score
      - country
    var_prefix: ip_rep
    health:
      every: 3s
      timeout: 1s
      rise: 3
      fall: 2
    log:
      global: true
      dontlog_normal: true
      tag: spoe_iprep
    messages:
      check_ip:
        event: on-client-session
        unless: "{ src 127.0.0.1 }"
        args:
          - ip=src
          - hdr(host)
          - expr_with_eq=str(a=b)
      check_req:
        args:
          - path=path
    groups:
      manual:
        - check_req
sites:
  example.com:
    tls: off
    spoe:
      - iprep
    to: 127.0.0.1:8080
"#,
    );
    assert_eq!(cfg.spoe.len(), 1);
    let e = &cfg.spoe[0];
    assert_eq!(e.name, "iprep");
    assert_eq!(e.to.len(), 2);
    assert!(matches!(e.to[0], Address::Ip(_)));
    assert!(matches!(e.to[1], Address::Unix(_)));
    assert_eq!(e.timeouts.hello, Duration::from_secs(2));
    assert_eq!(e.timeouts.idle, Duration::from_secs(45));
    assert_eq!(e.timeouts.processing, Duration::from_millis(15));
    assert_eq!(e.max_frame_size, 8192);
    assert_eq!(e.max_waiting_frames, 64);
    assert!(!e.pipelining);
    assert!(e.continue_on_error);
    assert!(e.force_set_var);
    assert_eq!(e.set_on_error.as_deref(), Some("err_code"));
    assert_eq!(e.set_process_time.as_deref(), Some("ptime"));
    assert_eq!(e.set_total_time.as_deref(), Some("ttime"));
    assert_eq!(e.register_var_names, vec!["ip_score", "country"]);
    assert_eq!(e.var_prefix, "ip_rep");
    let h = e.health.expect("health enabled");
    assert_eq!((h.every, h.timeout, h.rise, h.fall), (Duration::from_secs(3), Duration::from_secs(1), 3, 2));
    assert!(e.log.enabled && e.log.global && e.log.dontlog_normal);
    assert_eq!(e.log.tag.as_deref(), Some("spoe_iprep"));
    assert_eq!(e.messages.len(), 2);
    assert_eq!(e.messages[0].event, Some(SpoeEvent::OnClientSession));
    assert_eq!(e.messages[0].cond.as_ref().unwrap().text, "unless { src 127.0.0.1 }");
    assert_eq!(e.messages[0].args[0].name, "ip");
    assert_eq!(e.messages[0].args[0].expr.text, "src");
    assert_eq!(e.messages[0].args[1].name, "");
    assert_eq!(e.messages[0].args[1].expr.text, "hdr(host)");
    assert_eq!(e.messages[0].args[2].name, "expr_with_eq");
    assert_eq!(e.messages[0].args[2].expr.text, "str(a=b)");
    assert_eq!(e.groups.len(), 1);
    assert_eq!(e.groups[0].name, "manual");
    assert_eq!(e.groups[0].messages, vec!["check_req"]);
    assert_eq!(cfg.sites[0].spoe.len(), 1);
    assert_eq!(cfg.sites[0].spoe[0].text, "iprep");
}

#[test]
fn minimal_engine_defaults_and_spop_health_kind() {
    let cfg = load(
        r#"
spoe:
  waf:
    to: 127.0.0.1:9000
    messages:
      inspect:
        event: on-frontend-http-request
sites:
  a.test:
    tls: off
    spoe: waf
    to: 127.0.0.1:8080
    health:
      type: spop
"#,
    );
    let e = &cfg.spoe[0];
    assert_eq!(e.var_prefix, "waf");
    assert_eq!(e.max_frame_size, SpoeEngine::DEFAULT_MAX_FRAME_SIZE);
    assert_eq!(e.max_waiting_frames, SpoeEngine::DEFAULT_MAX_WAITING_FRAMES);
    assert!(e.pipelining);
    assert!(!e.continue_on_error);
    assert!(!e.force_set_var);
    assert!(e.health.is_none());
    assert!(!e.log.enabled);
    assert_eq!(cfg.sites[0].routes[0].action.proxy().unwrap().health.kind, CheckKind::Spop);
}

#[test]
fn rejects_unknown_empty_and_invalid_items() {
    // Unknown engine on site.
    let errs = errors("sites:\n  a.test:\n    tls: off\n    spoe: [missing]\n    to: 127.0.0.1:8080\n");
    assert!(errs.iter().any(|e| e.contains("missing") && e.contains("config.yaml:4")), "{errs:?}");

    // Unknown message in group.
    let errs = errors(
        r#"
spoe:
  waf:
    to: 127.0.0.1:9000
    messages:
      m1:
        event: on-frontend-http-request
    groups:
      g1: [nope]
sites:
  a.test: { tls: off, to: 127.0.0.1:8080 }
"#,
    );
    assert!(errs.iter().any(|e| e.contains("nope")), "{errs:?}");

    // Empty spoe block.
    let errs = errors("spoe: {}\nsites:\n  a.test: { tls: off, to: 127.0.0.1:8080 }\n");
    assert!(errs.iter().any(|e| e.contains("пуст")), "{errs:?}");

    // Empty to list.
    let errs = errors("spoe:\n  waf:\n    to: []\n    messages:\n      m: { event: on-frontend-http-request }\nsites:\n  a.test: { tls: off, to: 127.0.0.1:8080 }\n");
    assert!(errs.iter().any(|e| e.contains("пуст")), "{errs:?}");

    // Empty group list.
    let errs = errors("spoe:\n  waf:\n    to: 127.0.0.1:9000\n    messages:\n      m: { event: on-frontend-http-request }\n    groups:\n      g: []\nsites:\n  a.test: { tls: off, to: 127.0.0.1:8080 }\n");
    assert!(errs.iter().any(|e| e.contains("пуст")), "{errs:?}");

    // Orphan message (no event and not in any group).
    let errs = errors("spoe:\n  waf:\n    to: 127.0.0.1:9000\n    messages:\n      orphan: { args: [src] }\nsites:\n  a.test: { tls: off, to: 127.0.0.1:8080 }\n");
    assert!(errs.iter().any(|e| e.contains("orphan")), "{errs:?}");

    // Engine name with hyphen requires explicit var_prefix.
    let errs = errors("spoe:\n  ip-rep:\n    to: 127.0.0.1:9000\n    messages:\n      m: { event: on-frontend-http-request }\nsites:\n  a.test: { tls: off, to: 127.0.0.1:8080 }\n");
    assert!(errs.iter().any(|e| e.contains("var_prefix")), "{errs:?}");

    // Circular: agent address overlaps own TCP listener.
    let errs = errors(
        r#"
spoe:
  loop_agent:
    to: 127.0.0.1:19999
    messages:
      m: { event: on-client-session }
tcp:
  - listen: 127.0.0.1:19999
    spoe: [loop_agent]
    to: 127.0.0.1:8080
"#,
    );
    assert!(errs.iter().any(|e| e.contains("цикл")), "{errs:?}");
    // The other listeners of this process are no agents either.
    let agent = "spoe:\n  loop_agent:\n    to: 127.0.0.1:19999\n    messages:\n      m: { event: on-client-session }\ntcp:\n  - { listen: \"127.0.0.1:1\", spoe: [loop_agent], to: \"127.0.0.1:8080\" }\n";
    for own in [
        "log_forwards:\n  f: { bind: \"127.0.0.1:19999\", log: [\"stdout local0\"] }\n",
        "peers:\n  pp: { localpeer: pa, members: { pa: { address: \":19999\" } } }\nstick_tables:\n  t: { type: ip, size: 1k, peers: pp }\n",
    ] {
        let errs = errors(&format!("{agent}{own}"));
        assert!(errs.iter().any(|e| e.contains("цикл")), "{own}: {errs:?}");
    }
}

#[test]
fn rejects_events_that_have_no_place_here() {
    // TCP event on an HTTP site -> error.
    let errs = errors(
        r#"
spoe:
  tcp_only:
    to: 127.0.0.1:9000
    messages:
      m: { event: on-frontend-tcp-request }
sites:
  a.test:
    tls: off
    spoe: [tcp_only]
    to: 127.0.0.1:8080
"#,
    );
    assert!(errs.iter().any(|e| e.contains("on-frontend-tcp-request")), "{errs:?}");

    // Frontend event on an HTTP route -> error.
    let errs = errors(
        r#"
spoe:
  fe_only:
    to: 127.0.0.1:9000
    messages:
      m: { event: on-frontend-http-request }
sites:
  a.test:
    tls: off
    routes:
      - path: /*
        spoe: [fe_only]
        to: 127.0.0.1:8080
"#,
    );
    assert!(errs.iter().any(|e| e.contains("on-frontend-http-request")), "{errs:?}");

    // HTTP event on a TCP listener -> error.
    let errs = errors(
        r#"
spoe:
  http_only:
    to: 127.0.0.1:9000
    messages:
      m: { event: on-http-response }
tcp:
  - listen: 127.0.0.1:18080
    spoe: [http_only]
    to: 127.0.0.1:8080
"#,
    );
    assert!(errs.iter().any(|e| e.contains("on-http-response")), "{errs:?}");

    // on-server-session on a redirect-only route -> error.
    let errs = errors(
        r#"
spoe:
  srv:
    to: 127.0.0.1:9000
    messages:
      m: { event: on-server-session }
sites:
  a.test:
    tls: off
    routes:
      - path: /*
        spoe: [srv]
        redirect: { to: "https://example.com" }
"#,
    );
    assert!(errs.iter().any(|e| e.contains("on-server-session")), "{errs:?}");

    // Duplicate engine on site and its route -> error.
    let errs = errors(
        r#"
spoe:
  be:
    to: 127.0.0.1:9000
    messages:
      m: { event: on-backend-http-request }
sites:
  a.test:
    tls: off
    spoe: [be]
    routes:
      - path: /*
        spoe: [be]
        to: 127.0.0.1:8080
"#,
    );
    assert!(errs.iter().any(|e| e.contains("уже подключён")), "{errs:?}");
}
