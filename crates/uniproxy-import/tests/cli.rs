//! CLI: коды выхода 1 и 2, вывод YAML в stdout, предупреждения в stderr.

use std::process::Command;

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
