//! `run.zero_warning`, `run.quiet` and `run.nice`: how the process starts.

use std::io::{Read, Write};
use std::process::{Command, Stdio};

use crate::support::{BIN, Proc, api, connect, free_port, write_config};

/// A site whose configuration is taken with a warning: none of its servers has the TLS that is set.
fn warned(run: &str, port: u16) -> String {
    format!("run: {{ {run} }}\nlisten: {{ http: \"127.0.0.1:{port}\" }}\nsites:\n  a.test:\n    tls: off\n    to: [\"127.0.0.1:1\"]\n    health: off\n    backend_tls: {{ sni: b.test }}\n")
}

#[test]
fn with_zero_warning_a_warning_ends_the_start_and_the_check() {
    let run = |options: &str, args: &[&str]| {
        let file = write_config(&format!("zero-warning-{}-{}", options.len(), args.len()), &warned(options, free_port()));
        let out = Command::new(BIN).arg("-c").arg(&file).args(args).output().unwrap();
        (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    let (taken, said) = run("zero_warning: false", &["--check"]);
    assert!(taken && said.contains("warning: "), "{said}");
    for args in [&["--check"][..], &["--no-supervisor", "--threads", "1"]] {
        let (taken, said) = run("zero_warning: true", args);
        assert!(!taken && said.contains("run.zero_warning: 1 warning(s)"), "{args:?}: {said}");
    }
}

/// What it does not say is still there to be asked for.
#[test]
fn a_quiet_start_says_nothing_but_why_it_fails() {
    let (port, admin) = (free_port(), free_port());
    let text = warned("quiet: true", port).replace("listen: { ", &format!("api: {{ token: a-secret-that-is-long-enough }}\nlisten: {{ admin: \"127.0.0.1:{admin}\", "));
    let mut p = Proc(Command::new(BIN).arg("-c").arg(write_config("quiet-start", &text)).args(["--no-supervisor", "--threads", "1"]).stderr(Stdio::piped()).spawn().unwrap());
    connect(port);
    let logs = api(admin, "a-secret-that-is-long-enough", "show startup-logs");
    assert!(logs.contains("warning: ") && logs.contains("backend_tls"), "{logs}");
    let mut err = p.0.stderr.take().unwrap();
    drop(p);
    let mut said = String::new();
    err.read_to_string(&mut said).unwrap();
    assert!(!said.contains("warning: ") && !said.contains("listening"), "{said}");

    let broken = warned("quiet: true", port).replace("tls: off", "tls: { cert: /nonexistent.pem, key: /nonexistent.pem }").replace("{ http:", "{ https:");
    let out = Command::new(BIN).arg("-c").arg(write_config("quiet-broken", &broken)).args(["--no-supervisor"]).output().unwrap();
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("nonexistent.pem"), "{}", String::from_utf8_lossy(&out.stderr));
}

/// (To ask for less than one has takes root, so the test only goes up.)
#[test]
fn the_process_has_the_priority_of_run_nice() {
    let port = free_port();
    let file = write_config("nice", &warned("nice_at_start: 3, nice: 7", port));
    let p = Proc(Command::new(BIN).arg("-c").arg(file).args(["--no-supervisor", "--threads", "1"]).spawn().unwrap());
    connect(port);
    let nice = || {
        let out = Command::new("ps").args(["-o", "nice=", "-p", &p.0.id().to_string()]).output().unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    // (The port is open before the start is over.)
    let from = std::time::Instant::now();
    while nice() == "3" && from.elapsed().as_secs() < 10 {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_eq!(nice(), "7");
}

/// `run.proxy_v2_never_local`: what a health check says in its header. A server without the option
/// hears `LOCAL`.
#[test]
fn a_health_check_says_proxy_when_local_is_not_understood() {
    let said_with = |option: &str| {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let file = write_config(
            &format!("never-local-{}", option.len()),
            &format!(
                "{option}\nlisten: {{ http: \"127.0.0.1:{}\" }}\nsites:\n  a.test:\n    tls: off\n    to: [{{ addr: \"{}\", send_proxy: v2 }}]\n    health: {{ path: /up, every: 100ms }}\n",
                free_port(),
                l.local_addr().unwrap()
            ),
        );
        let _p = Proc(Command::new(BIN).arg("-c").arg(file).args(["--no-supervisor", "--threads", "1"]).spawn().unwrap());
        let mut head = [0; 16];
        l.accept().unwrap().0.read_exact(&mut head).unwrap();
        head
    };
    let signature = *b"\r\n\r\n\0\r\nQUIT\n";
    for (option, command) in [("run: { proxy_v2_never_local: true }", 0x21), ("", 0x20)] {
        let head = said_with(option);
        assert_eq!((&head[..12], head[12], head[13]), (&signature[..], command, 0), "{option}");
    }
}

/// `api.max_payload`: how many bytes of commands a request may have.
#[test]
fn the_payload_of_a_command_may_be_as_large_as_is_said() {
    const TOKEN: &str = "a-secret-that-is-long-enough";
    let answer = |more: &str| {
        let (port, admin) = (free_port(), free_port());
        let text = warned("nice: 0", port).replace("listen: { ", &format!("api: {{ token: {TOKEN}{more} }}\nlisten: {{ admin: \"127.0.0.1:{admin}\", "));
        let _p = Proc(Command::new(BIN).arg("-c").arg(write_config(&format!("payload-{}", more.len()), &text)).args(["--no-supervisor", "--threads", "1"]).spawn().unwrap());
        connect(port);
        let mut c = connect(admin);
        c.write_all(format!("POST /api HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {TOKEN}\r\nContent-Length: 100000\r\n\r\n").as_bytes()).unwrap();
        // (Who is refused hears it before the body.)
        if !more.is_empty() {
            c.write_all(format!("show version\nset ssl ocsp-response <<\n{}\n\n", "A".repeat(100_000 - 40)).as_bytes()).unwrap();
        }
        let mut said = String::new();
        c.read_to_string(&mut said).unwrap();
        said
    };
    assert!(answer("").contains("Content-Length, up to"), "100 KB is too much by default");
    let taken = answer(", max_payload: 128k");
    assert!(taken.contains(env!("CARGO_PKG_VERSION")) && !taken.contains("too long"), "{taken}");
}

/// `run.unreliable_rules`: a rule that is easy to get around is told of, and with `warn` it can end the
/// start.
#[test]
fn a_rule_that_is_easy_to_get_around_is_told_of() {
    let check = |run: &str| {
        let text = format!("run: {{ {run} }}\nlisten: {{ http: \"127.0.0.1:{}\" }}\nsites:\n  a.test:\n    tls: off\n    to: [\"127.0.0.1:1\"]\n    http_request:\n      - deny if {{ path_beg /admin }}\n", free_port());
        let out = Command::new(BIN).arg("-c").arg(write_config(&format!("unreliable-{}", run.len()), &text)).arg("--check").output().unwrap();
        (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    let (taken, said) = check("nice: 0");
    assert!(taken && said.contains("note: ") && said.contains(":8: ") && said.contains("no-warn"), "{said}");
    let (taken, said) = check("unreliable_rules: warn, zero_warning: true");
    assert!(!taken && said.contains("warning: "), "{said}");
    let (taken, said) = check("unreliable_rules: ignore, zero_warning: true");
    assert!(taken && !said.contains("no-warn"), "{said}");
}
