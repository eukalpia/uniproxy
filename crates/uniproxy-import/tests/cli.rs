//! CLI: коды выхода 1 и 2, вывод YAML в stdout, предупреждения в stderr.

use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

fn run(fixture: &str) -> std::process::Output {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    Command::new(env!("CARGO_BIN_EXE_uniproxy-import"))
        .arg(dir.join(fixture))
        .output()
        .expect("запуск uniproxy-import")
}

#[test]
fn warnings_exit_2_print_yaml_and_warnings() {
    let out = run("warn.cfg");
    assert_eq!(
        out.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("sites:"), "{stdout}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("warn.cfg:2:"), "{stderr}");
    assert!(stderr.contains("daemon"), "{stderr}");
}

#[test]
fn errors_exit_1_and_print_no_yaml() {
    let out = run("error.cfg");
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty(), "при ошибках YAML не выводится");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("error.cfg:4:"), "{stderr}");
    assert!(stderr.contains("frobnicate"), "{stderr}");
}

#[test]
fn missing_argument_is_usage_error_exit_1() {
    let out = Command::new(env!("CARGO_BIN_EXE_uniproxy-import"))
        .output()
        .expect("запуск");
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("использование"));
}

fn run_on(name: &str, text: &str, flags: &[&str]) -> std::process::Output {
    static RUNS: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!("uniproxy-import-cli-{}-{}", std::process::id(), RUNS.fetch_add(1, Ordering::Relaxed)));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(name), text).unwrap();
    std::fs::write(dir.join("part"), "respond \"from a file\"\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_uniproxy-import")).args(flags).arg(dir.join(name)).env("CADDY_PORT", "8081").output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    out
}

#[test]
fn a_caddyfile_is_known_by_its_name_or_by_the_flag() {
    let text = ":{$CADDY_PORT} {\n\timport part\n}\n";
    for (name, flags) in [("Caddyfile", &[][..]), ("Caddyfile.prod", &[]), ("site.caddyfile", &[]), ("other.txt", &["--caddy"])] {
        let out = run_on(name, text, flags);
        let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert_eq!(out.status.code(), Some(2), "{name}: {stderr}");
        assert!(stdout.contains("http: \":8081\"") && stdout.contains("from a file"), "{name}: {stdout}");
        assert!(stderr.contains(&format!("{name}:1: предупреждение: значение {{$CADDY_PORT}}")), "{name}: {stderr}");
    }
    // Any other name is an haproxy.cfg.
    assert_eq!(run_on("other.txt", text, &[]).status.code(), Some(1));
}

#[test]
fn errors_of_a_caddyfile_have_its_lines() {
    let out = run_on("Caddyfile", ":80 {\n\tnonsense\n}\n", &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("Caddyfile:2: ошибка:"));
}
