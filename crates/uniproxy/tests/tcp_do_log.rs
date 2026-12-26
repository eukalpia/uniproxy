//! `do-log` in the rules of a TCP listener: a line before the connection's own line, with the format
//! of its profile (`log_profiles`, by step); `drop` writes nothing; a client turned away by
//! `tcp-request connection` gets its `do-log` lines and no line of its own.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener};
use std::process::{ChildStdout, Stdio};

use crate::support::{BIN, Proc, connect, free_port, write_config};

fn echo() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut got = Vec::new();
            let _ = s.read_to_end(&mut got);
            let _ = s.write_all(&got);
        }
    });
    addr
}

/// A listener with the given profiles and rules; its access log goes to stdout.
fn listener(name: &str, profiles: &str, rules: &str) -> (u16, Proc, ChildStdout) {
    let (port, to) = (free_port(), echo());
    let log_profiles = if profiles.is_empty() { String::new() } else { format!("log_profiles:\n{profiles}") };
    let text = format!(
        "log: {{ access: stdout, tcp_format: \"%ci\" }}\n{log_profiles}tcp:\n  - listen: \"127.0.0.1:{port}\"\n    to: [\"{to}\"]\n    health: off\n    tcp_request:\n{rules}"
    );
    let mut child = std::process::Command::new(BIN).arg("-c").arg(write_config(name, &text)).args(["--threads", "1"]).stdout(Stdio::piped()).spawn().unwrap();
    let out = child.stdout.take().unwrap();
    (port, Proc(child), out)
}

fn lines(out: ChildStdout, count: usize) -> Vec<String> {
    BufReader::new(out).lines().take(count).map(Result::unwrap).collect()
}

/// One client that sends `text`, and then ends.
fn says(port: u16, text: &str) {
    let mut c = connect(port);
    c.write_all(text.as_bytes()).unwrap();
    c.shutdown(Shutdown::Write).unwrap();
    let mut got = String::new();
    let _ = c.read_to_string(&mut got);
}

#[test]
fn a_profile_line_comes_before_the_connection_line() {
    let profiles = "  audit:\n    steps: { tcp_req_cont: { format: \"AUDIT %ci\" } }\n";
    let (port, _p, out) = listener("tcp-do-log-step", profiles, "      - \"inspect-delay 2s\"\n      - \"content do-log profile audit\"\n");
    says(port, "hello");
    let seen = lines(out, 2);
    assert!(seen[0].starts_with("AUDIT 127.0.0.1"), "{seen:?}");
    assert_eq!(seen[1], "127.0.0.1", "{seen:?}");
}

#[test]
fn drop_writes_nothing_for_its_step() {
    let profiles = "  audit:\n    steps: { tcp_req_cont: { drop: true } }\n";
    let (port, _p, out) = listener("tcp-do-log-drop", profiles, "      - \"inspect-delay 2s\"\n      - \"content do-log profile audit\"\n");
    says(port, "hello");
    let seen = lines(out, 1);
    assert_eq!(seen[0], "127.0.0.1", "{seen:?}");
}

#[test]
fn any_is_the_line_of_a_step_without_its_own() {
    let profiles = "  audit:\n    steps: { any: { format: \"ANY %ci\" } }\n";
    let (port, _p, out) = listener("tcp-do-log-any", profiles, "      - \"inspect-delay 2s\"\n      - \"content do-log profile audit\"\n");
    says(port, "hello");
    let seen = lines(out, 2);
    assert!(seen[0].starts_with("ANY 127.0.0.1"), "{seen:?}");
}

#[test]
fn a_do_log_without_a_profile_writes_the_listener_line_again() {
    let (port, _p, out) = listener("tcp-do-log-plain", "", "      - \"inspect-delay 2s\"\n      - \"content do-log\"\n");
    says(port, "hello");
    let seen = lines(out, 2);
    assert_eq!(seen, ["127.0.0.1", "127.0.0.1"], "{seen:?}");
}

#[test]
fn a_client_turned_away_at_connection_gets_its_do_log_line_only() {
    let profiles = "  refused:\n    steps: { tcp_req_conn: { format: \"REFUSED %ci\" } }\n";
    let (port, _p, out) = listener("tcp-do-log-refused", profiles, "      - \"connection do-log profile refused\"\n      - \"connection reject\"\n");
    // The first client is turned away; the do-log line is written, and no line of its own.
    let mut c = connect(port);
    let mut got = Vec::new();
    let _ = c.read_to_end(&mut got);
    assert!(got.is_empty());
    let seen = lines(out, 1);
    assert!(seen[0].starts_with("REFUSED 127.0.0.1"), "{seen:?}");
}

/// A server that says `hi` to each client at once, and then ends its side.
fn greeter() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let _ = s.write_all(b"hi");
            let _ = s.shutdown(std::net::Shutdown::Write);
        }
    });
    addr
}

#[test]
fn a_do_log_of_tcp_response_content_is_written_with_its_profile() {
    let (port, to) = (free_port(), greeter());
    let profiles = "  answer:\n    steps: { tcp_res_cont: { format: \"ANSWER %ci\" } }\n";
    let text = format!(
        "log: {{ access: stdout, tcp_format: \"%ci\" }}\nlog_profiles:\n{profiles}tcp:\n  - listen: \"127.0.0.1:{port}\"\n    to: [\"{to}\"]\n    health: off\n    tcp_response: [\"content do-log profile answer\"]\n"
    );
    let mut child = std::process::Command::new(BIN).arg("-c").arg(write_config("tcp-do-log-response", &text)).args(["--threads", "1"]).stdout(Stdio::piped()).spawn().unwrap();
    let out = child.stdout.take().unwrap();
    let _p = Proc(child);
    let mut c = connect(port);
    // The client sends nothing and ends its side, so the tunnel ends when the server does.
    c.shutdown(Shutdown::Write).unwrap();
    let mut got = String::new();
    let _ = c.read_to_string(&mut got);
    assert_eq!(got, "hi");
    let seen = lines(out, 2);
    assert!(seen[0].starts_with("ANSWER 127.0.0.1"), "{seen:?}");
    assert_eq!(seen[1], "127.0.0.1", "{seen:?}");
}

/// A client turned away at connection (because another one is open) gets its `do-log` line and no
/// line of its own: the lines are counted. The first client is served when it ends, so its line
/// comes second; a line of the refused one would come before it as `127.0.0.1 0`.
#[test]
fn a_refused_client_counts_as_one_do_log_line_and_no_line_of_its_own() {
    let (port, to) = (free_port(), echo());
    let profiles = "  refused:\n    steps: { tcp_req_conn: { format: \"REFUSED %ci\" } }\n";
    let text = format!(
        "log: {{ access: stdout, tcp_format: \"%ci %U\" }}\nlog_profiles:\n{profiles}tcp:\n  - listen: \"127.0.0.1:{port}\"\n    to: [\"{to}\"]\n    health: off\n    tcp_request:\n      - \"connection do-log profile refused\"\n      - \"connection reject if {{ fe_conn gt 1 }}\"\n"
    );
    let mut child = std::process::Command::new(BIN).arg("-c").arg(write_config("tcp-do-log-count", &text)).args(["--threads", "1"]).stdout(Stdio::piped()).spawn().unwrap();
    let out = child.stdout.take().unwrap();
    let _p = Proc(child);
    // The first client stays open: the second one finds it there, and is turned away.
    let mut first = connect(port);
    first.write_all(b"hello").unwrap();
    let mut second = connect(port);
    let mut got = Vec::new();
    let _ = second.read_to_end(&mut got);
    assert!(got.is_empty());
    // The first client ends; its own line is the only one after the refused client's line.
    first.shutdown(Shutdown::Write).unwrap();
    let mut said = String::new();
    let _ = first.read_to_string(&mut said);
    let seen = lines(out, 2);
    assert_eq!(seen, ["REFUSED 127.0.0.1", "127.0.0.1 5"], "{seen:?}");
}
