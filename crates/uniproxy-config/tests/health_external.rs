//! `health.external` and `run.external_checks`.

use uniproxy_config::from_yaml;
use uniproxy_config::model::{CheckKind, Config, ExternalChecks, HealthCheck};

fn said(errors: Vec<uniproxy_config::ConfigError>) -> String {
    errors.iter().map(|e| format!("{e}\n")).collect()
}

fn load(run: &str, health: &str) -> Result<Config, String> {
    let text = format!("{run}sites:\n  a.test:\n    to: 10.0.0.1:80\n    health: {health}\n");
    from_yaml(&text, "t.yaml").map_err(said)
}

fn health(health: &str) -> HealthCheck {
    let cfg = load("run: {external_checks: true}\n", health).unwrap();
    cfg.sites[0].routes[0].action.proxy().unwrap().health.clone()
}

fn program(command: &str, path: &str) -> CheckKind {
    CheckKind::External { command: command.into(), path: path.into() }
}

#[test]
fn a_program_is_a_kind_of_check() {
    assert_eq!(health("{external: /opt/check, every: 3s}").kind, program("/opt/check", "/usr/bin:/bin"));
    assert_eq!(health("{type: external, external: {command: check-db, path: \"/opt/a:/bin\"}}").kind, program("check-db", "/opt/a:/bin"));
    assert_eq!(health("{external: /opt/check}").path, None);
}

#[test]
fn what_is_wrong_is_told_with_its_place() {
    for (text, why) in [
        ("{external: ./check}", "не путь от корня"),
        ("{external: \"\"}", ""),
        ("{external: /opt/}", "не путь от корня"),
        ("{external: {path: /bin}}", "нет command"),
        ("{external: {command: a, path: \"/bin:\"}}", "каждый от корня"),
        ("{external: {command: a, path: bin}}", "каждый от корня"),
        ("{external: {command: a, args: [b]}}", "args"),
        ("{external: /a, path: /health}", "у проверки программой нет path"),
        ("{external: /a, port: 90}", "у проверки программой нет port"),
        ("{external: /a, then: [{connect: {}}]}", "у проверки программой нет then"),
        ("{type: tcp, external: /a}", "только для вида external"),
        ("{type: external}", "требует программу"),
    ] {
        let e = load("run: {external_checks: true}\n", text).unwrap_err();
        assert!(e.contains(why) && e.contains("t.yaml:5:"), "{text}: {e}");
    }
}

#[test]
fn no_program_runs_without_a_word_that_allows_it() {
    for run in ["", "run: {}\n", "run: {external_checks: false}\n"] {
        let e = load(run, "{external: /opt/check}").unwrap_err();
        assert!(e.contains("проверка программой не разрешена") && e.contains("external_checks: true"), "{run}: {e}");
    }
    let named = "checks:\n  db: {external: /opt/check}\ntcp:\n  - listen: \":5432\"\n    to: 10.0.0.1:5432\n    health: {external: /opt/other}\n";
    let e = from_yaml(named, "t.yaml").map_err(said).unwrap_err();
    assert_eq!(e.matches("не разрешена").count(), 2, "{e}");
    // A site may be called so.
    let site = "sites:\n  external:\n    to: 10.0.0.1:80\n    paths: {/external: 10.0.0.2:80}\n";
    assert!(!from_yaml(site, "t.yaml").map_err(said).err().unwrap_or_default().contains("не разрешена"));
}

#[test]
fn how_they_run_is_said_for_the_process() {
    let run = |text: &str| load(&format!("run: {{external_checks: {text}}}\n"), "off").map(|c| c.run.external_checks);
    assert_eq!(run("true"), Ok(Some(ExternalChecks::default())));
    assert_eq!(run("{preserve_env: true, setuid: true, at_once: 4}"), Ok(Some(ExternalChecks { preserve_env: true, setuid: true, at_once: 4 })));
    assert_eq!(run("false"), Ok(None));
    for (text, why) in [("{at_once: 0}", "at_once"), ("{at_once: 1001}", "at_once"), ("maybe", "true"), ("{shell: true}", "shell")] {
        let e = run(text).unwrap_err();
        assert!(e.contains(why), "{text}: {e}");
    }
}
