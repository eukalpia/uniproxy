//! Tests for HAProxy SPOE import: SPOE.txt 2.5 example, scopes, options, `mode spop`,
//! `option spop-check`, `healthcheck type spop-check`, `send-spoe-group`, warnings and errors
//! with line numbers.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use uniproxy_config::model::{CheckKind, SpoeEvent};
use uniproxy_import::{Severity, convert};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "uniproxy-import-spoe-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, name: &str, content: &str) {
        std::fs::write(self.0.join(name), content).unwrap();
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn spoe_txt_section_2_5_example_imports_and_roundtrips() {
    let dir = TempDir::new("doc25");
    dir.write("whitelist.lst", "127.0.0.1\n10.0.0.0/8\n");
    dir.write(
        "spoe-ip-reputation.conf",
        "\
[ip-reputation]

spoe-agent iprep-agent
    messages get-ip-reputation

    option var-prefix iprep

    timeout processing 10ms

    use-backend iprep-servers

spoe-message get-ip-reputation
    args ip=src
    event on-client-session if ! { src -f whitelist.lst }
",
    );

    let cfg = "\
frontend www
    mode http
    bind *:8080

    filter spoe engine ip-reputation config spoe-ip-reputation.conf

    # Reject connection if the IP reputation is under 20
    tcp-request content reject if { var(sess.iprep.ip_score) -m int lt 20 }

    default_backend http-servers

backend http-servers
    mode http
    server http 127.0.0.1:8081

backend iprep-servers
    mode spop
    balance roundrobin

    timeout connect 5s
    timeout server  3m

    server iprep1 127.0.0.1:12345
    server iprep2 127.0.0.1:12346
";

    let conv = convert(cfg, "haproxy.cfg", Some(&dir.0));
    assert!(conv.yaml.is_some(), "diagnostics: {:?}", conv.diagnostics);
    let errors: Vec<_> = conv
        .diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .collect();
    assert!(errors.is_empty(), "unexpected errors: {errors:?}");

    let yaml = conv.yaml.unwrap();
    let parsed = uniproxy_config::from_yaml(&yaml, "uniproxy.yaml").unwrap();
    assert_eq!(parsed.spoe.len(), 1);
    let eng = &parsed.spoe[0];
    assert_eq!(eng.name, "ip-reputation");
    assert_eq!(eng.var_prefix, "iprep");
    assert_eq!(eng.to.len(), 2);
    assert_eq!(eng.timeouts.processing, std::time::Duration::from_millis(10));
    assert_eq!(eng.messages.len(), 1);
    assert_eq!(eng.messages[0].name, "get-ip-reputation");
    assert_eq!(eng.messages[0].event, Some(SpoeEvent::OnClientSession));
    assert_eq!(eng.messages[0].args.len(), 1);
    assert_eq!(eng.messages[0].args[0].name, "ip");
    assert_eq!(eng.messages[0].args[0].expr.text, "src");
    assert!(eng.messages[0].cond.as_ref().unwrap().text.contains("whitelist.lst"));

    assert_eq!(parsed.sites.len(), 1);
    assert_eq!(parsed.sites[0].spoe.len(), 1);
    assert_eq!(parsed.sites[0].spoe[0].text, "ip-reputation");
    assert!(
        parsed.sites[0]
            .http_request
            .iter()
            .any(|r| r.text.contains("reject if { var(sess.iprep.ip_score) -m int lt 20 }")),
        "lifted reject rule missing: {:?}",
        parsed.sites[0].http_request
    );
}

#[test]
fn spop_check_groups_options_and_healthcheck_section_import() {
    let dir = TempDir::new("full");
    dir.write(
        "waf.conf",
        "\
[waf]
spoe-agent waf-agent
    use-backend waf-agents
    groups check-req check-res
    timeout hello 2s
    timeout idle 45s
    timeout processing 100ms
    max-frame-size 32768
    max-waiting-frames 64
    no option pipelining
    option continue-on-error
    option force-set-var
    option set-on-error err
    option set-process-time ptime
    option set-total-time ttime
    option var-prefix waf
    register-var-names score verdict
    log global
    option dontlog-normal
    # deprecated options emit warnings instead of errors:
    maxconnrate 500
    option async

spoe-message inspect-req
    acl is_api path_beg /api
    args ip=src host=req.hdr(host) path
    event on-frontend-http-request if is_api

spoe-message inspect-res
    args st=status

spoe-group check-req
    messages inspect-req

spoe-group check-res
    messages inspect-res
",
    );

    let cfg = "\
healthcheck spop-hc
    type spop-check

frontend web
    mode http
    bind *:8080
    filter spoe engine waf config waf.conf
    http-request send-spoe-group waf check-req
    http-response send-spoe-group waf check-res
    default_backend app

backend app
    mode http
    server s1 127.0.0.1:8081

backend waf-agents
    mode spop
    option spop-check
    timeout check 3s
    server a1 127.0.0.1:12345 check inter 4s rise 3 fall 2

listen tcp-spop
    mode tcp
    bind *:9000
    option spop-check
    server t1 127.0.0.1:12345 check

listen tcp-named-spop
    mode tcp
    bind *:9001
    server t2 127.0.0.1:12345 check healthcheck spop-hc
";

    let conv = convert(cfg, "haproxy.cfg", Some(&dir.0));
    assert!(conv.yaml.is_some(), "diagnostics: {:?}", conv.diagnostics);
    // Deprecated `maxconnrate` and `option async` produce warnings.
    assert!(
        conv.diagnostics
            .iter()
            .any(|d| d.severity == Severity::Warning && d.message.contains("maxconnrate")),
        "{:?}",
        conv.diagnostics
    );
    assert!(
        conv.diagnostics
            .iter()
            .any(|d| d.severity == Severity::Warning && d.message.contains("async")),
        "{:?}",
        conv.diagnostics
    );

    let parsed = uniproxy_config::from_yaml(&conv.yaml.unwrap(), "uniproxy.yaml").unwrap();
    let eng = &parsed.spoe[0];
    assert_eq!(eng.name, "waf");
    assert_eq!(eng.var_prefix, "waf");
    assert_eq!(eng.max_frame_size, 32768);
    assert_eq!(eng.max_waiting_frames, 64);
    assert!(!eng.pipelining);
    assert!(eng.continue_on_error);
    assert!(eng.force_set_var);
    assert_eq!(eng.set_on_error.as_deref(), Some("err"));
    assert_eq!(eng.set_process_time.as_deref(), Some("ptime"));
    assert_eq!(eng.set_total_time.as_deref(), Some("ttime"));
    assert_eq!(eng.register_var_names, vec!["score", "verdict"]);
    assert!(eng.log.enabled && eng.log.global && eng.log.dontlog_normal);
    let hc = eng.health.expect("option spop-check produces SpoeHealth");
    assert_eq!(hc.every, std::time::Duration::from_secs(4));
    assert_eq!(hc.timeout, std::time::Duration::from_secs(3));
    assert_eq!(hc.rise, 3);
    assert_eq!(hc.fall, 2);
    assert_eq!(eng.groups.len(), 2);

    // TCP listeners with `option spop-check` and `healthcheck spop-hc` both get CheckKind::Spop.
    assert_eq!(parsed.tcp.len(), 2);
    assert_eq!(parsed.tcp[0].pool.health.kind, CheckKind::Spop);
    assert_eq!(
        parsed.tcp[1].pool.backends[0].check.as_ref().unwrap().base.as_ref().unwrap().kind,
        CheckKind::Spop
    );
}

#[test]
fn spoe_errors_report_lines_for_bad_scopes_modes_events_and_groups() {
    let dir = TempDir::new("errs");
    dir.write(
        "bad.conf",
        "\
[tcp-only]
spoe-agent a
    use-backend agents
    messages m1
spoe-message m1
    args ip=src
    event on-frontend-tcp-request
",
    );

    // 1. TCP-only event attached to HTTP frontend + unknown group in send-spoe-group.
    let cfg1 = "\
frontend web
    mode http
    bind *:8080
    filter spoe engine tcp-only config bad.conf
    http-request send-spoe-group tcp-only nope
    default_backend app

backend app
    mode http
    server s1 127.0.0.1:8081

backend agents
    mode tcp
    server a1 127.0.0.1:12345
";
    let conv1 = convert(cfg1, "haproxy.cfg", Some(&dir.0));
    assert!(conv1.yaml.is_none());
    assert!(
        conv1.diagnostics.iter().any(|d| d.severity == Severity::Error && d.line == 4 && d.message.contains("on-frontend-tcp-request")),
        "{:?}",
        conv1.diagnostics
    );
    assert!(
        conv1.diagnostics.iter().any(|d| d.severity == Severity::Error && d.line == 5 && d.message.contains("nope")),
        "{:?}",
        conv1.diagnostics
    );

    // 2. `mode spop` on a frontend is rejected with its line.
    let cfg2 = "\
frontend bad
    mode spop
    bind *:8080
";
    let conv2 = convert(cfg2, "haproxy.cfg", Some(&dir.0));
    assert!(conv2.yaml.is_none());
    assert!(
        conv2.diagnostics.iter().any(|d| d.severity == Severity::Error && d.line == 2 && d.message.contains("mode spop")),
        "{:?}",
        conv2.diagnostics
    );

    // 3. Missing scope in SPOE file reports line of `filter spoe`.
    let cfg3 = "\
frontend web
    mode http
    bind *:8080
    filter spoe engine missing-scope config bad.conf
    default_backend app

backend app
    mode http
    server s1 127.0.0.1:8081
";
    let conv3 = convert(cfg3, "haproxy.cfg", Some(&dir.0));
    assert!(conv3.yaml.is_none());
    assert!(
        conv3.diagnostics.iter().any(|d| d.severity == Severity::Error && d.line == 4 && d.message.contains("missing-scope")),
        "{:?}",
        conv3.diagnostics
    );
}

#[test]
fn filter_config_spoe_requires_enabled() {
    let dir = TempDir::new("spoe-filter-cfg");
    dir.write(
        "agent.conf",
        "\
[my-spoe]
spoe-agent my_agent
    messages ping
    use-backend spoe_be

spoe-message ping
    args src
    event on-frontend-http-request
",
    );

    let cfg = "\
frontend web
    mode http
    bind *:8080
    filter-config spoe id f1 enabled engine my-spoe config agent.conf
    filter-config spoe id f2 engine my-spoe config agent.conf
    default_backend app

backend app
    mode http
    server s1 127.0.0.1:8081

backend spoe_be
    mode spop
    server a1 127.0.0.1:12345
";
    let conv = convert(cfg, "haproxy.cfg", Some(&dir.0));
    let yaml = conv.yaml.as_deref().unwrap_or_else(|| panic!("diags: {:?}", conv.diagnostics));
    assert!(
        conv.diagnostics
            .iter()
            .any(|d| d.severity == Severity::Warning && d.line == 5 && d.message.contains("без enabled")),
        "{:?}",
        conv.diagnostics
    );
    let parsed = uniproxy_config::from_yaml(yaml, "out.yaml").expect("valid yaml");
    assert_eq!(parsed.spoe.len(), 1);
    assert_eq!(parsed.sites[0].spoe.len(), 1);
    assert_eq!(parsed.sites[0].spoe[0].text, "my-spoe");
}

const ONE_AGENT: &str = "[waf]\nspoe-agent waf\n    use-backend agents\n    messages m\nspoe-message m\n    args ip=src\n    event on-frontend-http-request\n";

fn with_server(more: &str) -> String {
    format!("frontend web\n    mode http\n    bind *:8080\n    filter spoe engine waf config a.conf\n    default_backend app\n\nbackend app\n    mode http\n    server s1 127.0.0.1:8081\n\nbackend agents\n    mode tcp\n    server a1 127.0.0.1:12345 {more}\n")
}

/// An agent that wants TLS must not be spoken to in the clear, and nothing is left out in silence.
#[test]
fn what_a_server_of_agents_has_and_we_have_not_is_said() {
    let dir = TempDir::new("params");
    dir.write("a.conf", ONE_AGENT);
    for (more, severity, word) in [
        ("ssl verify none", Severity::Error, "ssl"),
        ("send-proxy", Severity::Error, "send-proxy"),
        ("backup", Severity::Warning, "backup"),
        ("weight 7", Severity::Warning, "weight"),
        ("maxconn 9", Severity::Warning, "maxconn"),
    ] {
        let conv = convert(&with_server(more), "haproxy.cfg", Some(&dir.0));
        assert!(conv.diagnostics.iter().any(|d| d.severity == severity && d.line == 13 && d.message.contains(word)), "{more}: {:?}", conv.diagnostics);
        assert_eq!(conv.yaml.is_none(), severity == Severity::Error, "{more}");
    }
}

/// Two files with an engine of one name: they are the same only if they say the same.
#[test]
fn engines_of_one_name_with_other_messages_are_an_error() {
    let dir = TempDir::new("same");
    dir.write("a.conf", ONE_AGENT);
    dir.write("b.conf", &ONE_AGENT.replace("ip=src", "path=path"));
    let cfg = with_server("").replace("backend app\n    mode http\n", "backend app\n    mode http\n    filter spoe engine waf config b.conf\n");
    let conv = convert(&cfg, "haproxy.cfg", Some(&dir.0));
    assert!(conv.yaml.is_none());
    assert!(conv.diagnostics.iter().any(|d| d.severity == Severity::Error && d.message.contains("waf")), "{:?}", conv.diagnostics);
}

const FRONT: &str = "frontend web\n    bind :8080\n    mode http\n    filter spoe config spoe.conf\n    default_backend app\nbackend app\n    mode http\n    server s1 10.0.0.1:8080\nbackend agents\n    mode tcp\n    server a1 10.0.0.9:12345\n";

fn engine_of(src: &str, message: &str, agent: &str) -> uniproxy_import::Conversion {
    let dir = TempDir::new("words");
    dir.write("spoe.conf", &format!("spoe-agent auth\n    messages ask\n    timeout processing 1s\n    use-backend agents\n{agent}spoe-message ask\n    args ip=src\n{message}"));
    convert(src, "haproxy.cfg", Some(&dir.0))
}

/// The files of agents have the variables of the main one, and rules are cut out of the line with these in it.
#[test]
fn variables_in_the_file_of_agents_are_put_in_their_places() {
    let src = format!("global\n    setenv NET 10.0.0.0/8\n{FRONT}");
    let c = engine_of(&src, "    acl known src \"$NET\" \"${NONE-192.0.2.0/24}\" # as in the office\n    event on-frontend-http-request if known { path \"${NONE-/a}\" } # and there\n", "    log \"${NONE-127.0.0.1:514}\" local0 # said twice\n");
    let yaml = c.yaml.unwrap_or_else(|| panic!("{:#?}", c.diagnostics));
    let cfg = uniproxy_config::from_yaml(&yaml, "uniproxy.yaml").unwrap();
    let engine = &cfg.spoe[0];
    assert_eq!(engine.messages[0].acls[0].body.text, "src \"10.0.0.0/8\" \"192.0.2.0/24\"");
    assert_eq!(engine.messages[0].cond.as_ref().unwrap().text, "if known { path \"/a\" }");
    assert_eq!(engine.log.targets[0].text, "127.0.0.1:514 local0");
}

#[test]
fn a_variable_that_is_not_there_moves_nothing_and_is_told_of() {
    for cond in ["\"${NOT_THERE_AT_ALL}\" if { path /a }", "if { path \"${NOT_THERE_AT_ALL}\" } é", "if \"${N-$$$$$$$$$$$$$$$$$$$$$$$$}\""] {
        let c = engine_of(FRONT, &format!("    event on-frontend-http-request {cond}\n    acl \"${{NOT_THERE_AT_ALL}}\" é\n"), "");
        assert!(c.diagnostics.iter().any(|d| d.line == 4 && d.severity == Severity::Error), "{cond}: {:#?}", c.diagnostics);
    }
    let c = engine_of(FRONT, "    event on-frontend-http-request if { path /a \"${NOT_THERE_AT_ALL}\" }\n", "");
    assert!(c.diagnostics.iter().any(|d| d.line == 4 && d.message.contains("NOT_THERE_AT_ALL")), "{:#?}", c.diagnostics);
}
