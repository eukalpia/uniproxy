//! Health checks by a program (`health.external`), in the whole process.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use crate::support::{BIN, Proc, connect, free_port, write_config};

fn file(name: &str) -> PathBuf {
    std::env::temp_dir().canonicalize().unwrap().join(format!("uniproxy-external-check-{}-{name}", std::process::id()))
}

fn script(name: &str, text: &str) -> PathBuf {
    let path = file(name);
    std::fs::write(&path, text).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

fn config(name: &str, run: &str, program: &Path) -> (PathBuf, u16) {
    let port = free_port();
    let text = format!(
        "run: {run}\nlisten: {{ http: \"127.0.0.1:{port}\" }}\nlog: {{ access: off }}\nsites:\n  a.test:\n    to: \"127.0.0.1:9\"\n    tls: off\n    health: {{external: \"{}\", every: 50ms, timeout: 60s, rise: 1, init_state: down}}\n",
        program.display()
    );
    (write_config(name, &text), port)
}

fn text_of(path: &Path) -> String {
    let began = Instant::now();
    loop {
        match std::fs::read_to_string(path) {
            Ok(text) if text.ends_with('\n') => return text,
            _ => assert!(began.elapsed() < Duration::from_secs(20), "{} is not written", path.display()),
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The program sees the environment that is said, and what it does ends with the proxy.
#[test]
fn a_program_that_checks_ends_with_the_proxy() {
    for keeps in [false, true] {
        let told = file(&format!("told-{keeps}"));
        let program = script(&format!("run-{keeps}"), &format!("#!/bin/sh\ntrap '' TERM\nsleep 600 &\n{{ env; echo pid=$!; }} > {0}.new\nmv {0}.new {0}\nwait\n", told.display()));
        let (config, port) = config(&format!("external-{keeps}"), &format!("{{external_checks: {{preserve_env: {keeps}}}}}"), &program);
        let mut running = Proc(Command::new(BIN).arg("-c").arg(config).args(["--threads", "1"]).env("OF_THE_OPERATOR", "1").spawn().unwrap());
        let said = text_of(&told);
        drop(connect(port));
        assert!(said.contains("\nHAPROXY_SERVER_ADDR=127.0.0.1\n") || said.starts_with("HAPROXY_SERVER_ADDR=127.0.0.1\n"), "{said}");
        assert_eq!(said.contains("OF_THE_OPERATOR=1\n"), keeps, "{said}");
        // Not even then: the numbers of the listeners, and the word between the master and its worker.
        assert!(!said.contains("UNIPROXY_"), "{said}");
        let id = said.lines().find_map(|l| l.strip_prefix("HAPROXY_WORKER_ID=")).unwrap();
        assert!(!id.is_empty());
        let pid: u32 = said.lines().find_map(|l| l.strip_prefix("pid=")).unwrap().parse().unwrap();
        uniproxy_io::inherit::kill(running.0.id(), libc::SIGTERM).unwrap();
        running.0.wait().unwrap();
        let began = Instant::now();
        while uniproxy_io::inherit::kill(pid, 0).is_ok() {
            assert!(began.elapsed() < Duration::from_secs(10), "{pid} has outlived the proxy");
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = (std::fs::remove_file(&told), std::fs::remove_file(&program));
    }
}

/// It is said at the start, and not by servers that are down for ever. Whoever only checks the file may be
/// on another machine.
#[test]
fn a_program_that_is_not_there_stops_the_start() {
    let nobody = script("no-interpreter", "#!/opt/no-such-shell\n");
    let jail = std::env::temp_dir();
    for (name, run, program, why) in [
        ("missing", "{external_checks: true}".to_string(), Path::new("/opt/no-such-program"), "no program /opt/no-such-program"),
        ("interpreter", "{external_checks: true}".to_string(), &nobody, "needs /opt/no-such-shell"),
        ("chroot", format!("{{external_checks: true, chroot: \"{}\"}}", jail.display()), Path::new("/bin/sh"), "(run.chroot)"),
    ] {
        let (config, _) = config(&format!("external-{name}"), &run, program);
        let out = Command::new(BIN).arg("-c").arg(&config).args(["--threads", "1"]).output().unwrap();
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && said.contains(why), "{name}: {said}");
        let out = Command::new(BIN).arg("--check").arg("-c").arg(&config).output().unwrap();
        let said = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(out.status.success() && said.contains(why), "{name}: {said}");
    }
    std::fs::remove_file(&nobody).unwrap();
}
