//! `option external-check` with its command, its path and the word in `global` that allows it.

use crate::common;
use common::*;
use std::time::Duration;
use uniproxy_config::model::{CheckKind, ExternalChecks, HealthCheck};
use uniproxy_import::Severity;

fn app(global: &str, defaults: &str, backend: &str) -> String {
    format!(
        "global\n{global}defaults\n    mode http\n{defaults}frontend web\n    bind :8080\n    acl h hdr(host) -i a.example.com\n    use_backend app if h\nbackend app\n{backend}    server s1 10.0.0.1:8080 check inter 3s port 99\n"
    )
}

const ALLOWED: &str = "    external-check\n    insecure-fork-wanted\n";
const LINES: &str = "    option external-check\n    external-check path \"/opt/bin:/bin\"\n    external-check command /opt/check-db\n";

fn health(src: &str) -> (HealthCheck, Option<ExternalChecks>) {
    let (cfg, _) = ok(src);
    (only_proxy(&cfg, "a.example.com").health, cfg.run.external_checks)
}

#[test]
fn the_program_and_its_path_become_the_check() {
    let kind = CheckKind::External { command: "/opt/check-db".into(), path: "/opt/bin:/bin".into() };
    let (h, allowed) = health(&app(ALLOWED, "", LINES));
    assert_eq!((h.kind.clone(), h.port, h.timeout), (kind.clone(), None, Duration::from_secs(3)), "its time is inter");
    assert_eq!(allowed, Some(ExternalChecks::default()));
    // From the defaults, where a frontend takes no notice of them.
    let (h, allowed) = health(&app("    insecure-setuid-wanted\n    external-check preserve-env\n", LINES, ""));
    assert_eq!((h.kind, allowed.map(|a| (a.preserve_env, a.setuid))), (kind, Some((true, true))));
    let (h, _) = health(&app(ALLOWED, "    timeout connect 1s\n    timeout check 20s\n", LINES));
    assert_eq!(h.timeout, Duration::from_secs(1), "the shorter of inter and timeout connect");
    let (h, _) = health(&app(ALLOWED, "", "    option external-check\n    external-check command check-db\n"));
    assert_eq!(h.kind, CheckKind::External { command: "check-db".into(), path: "/usr/bin:/bin".into() });
}

#[test]
fn what_haproxy_refuses_is_refused_at_its_line() {
    let errors = |src: &str, line: usize, what: &str| {
        let errs = fail(src);
        assert!(has(&errs, Severity::Error, line, what), "{what}: {errs:#?}");
    };
    errors(&app("", "", LINES), 9, "нет external-check");
    errors(&app(ALLOWED, "", "    option external-check\n"), 11, "нет external-check command");
    errors(&app(ALLOWED, "", "    option external-check\n    external-check command bin/check\n"), 12, "путь от корня");
    errors(&app(ALLOWED, "", "    external-check shell /bin/sh\n"), 11, "нужно command");
    errors(&app("    external-check always\n", "", ""), 2, "preserve-env");
}
