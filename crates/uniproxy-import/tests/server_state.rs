//! `server-state-base`, `server-state-file`, `load-server-state-from-file` and
//! `server-state-file-name`: one file of the configuration, and the rest named as not carried over.

use crate::common::*;

const BACKEND: &str = "defaults\n\
\x20   mode http\n\
frontend web\n\
\x20   bind :8080\n\
\x20   default_backend app\n\
backend app\n\
\x20   server s1 10.0.0.1:8080\n";

#[test]
fn the_state_file_is_joined_with_its_base_and_is_only_read() {
    let src = format!("global\n\x20   server-state-base /var/lib/haproxy\n\x20   server-state-file servers.state\n{BACKEND}");
    let (cfg, _) = ok(&src);
    let state = cfg.server_state.expect("server_state");
    assert_eq!(state.file.to_str(), Some("/var/lib/haproxy/servers.state"));
    assert!(!state.save, "HAProxy never writes its file; the operator does");
}

#[test]
fn a_relative_state_file_without_a_base_is_named_as_relative_to_the_config() {
    let src = format!("global\n\x20   server-state-file servers.state\n{BACKEND}");
    let (cfg, d) = ok(&src);
    assert_eq!(cfg.server_state.expect("server_state").file.to_str(), Some("servers.state"));
    assert!(has_warning(&d, 2, "относительным"));
}

#[test]
fn a_second_state_file_is_an_error_at_its_line() {
    let d = fail("global\n\x20   server-state-file /a\n\x20   server-state-file /b\n");
    assert!(has_error(&d, 3, "задан дважды"));
}

#[test]
fn what_one_file_cannot_say_is_named_with_its_line() {
    let src = format!(
        "global\n\x20   server-state-file /var/lib/haproxy/s\n{BACKEND}\
         \x20   load-server-state-from-file none\n\x20   server-state-file-name app.state\n"
    );
    let (cfg, d) = ok(&src);
    assert!(cfg.server_state.is_some());
    let line_none = src.lines().position(|l| l.contains("load-server-state-from-file none")).unwrap() + 1;
    let line_name = src.lines().position(|l| l.contains("server-state-file-name")).unwrap() + 1;
    assert!(has_warning(&d, line_none, "load-server-state-from-file none"));
    assert!(has_warning(&d, line_name, "server-state-file-name"));
}

#[test]
fn load_from_the_global_file_needs_no_warning() {
    let src = format!("global\n\x20   server-state-file /var/lib/haproxy/s\n{BACKEND}\x20   load-server-state-from-file global\n");
    let (_, d) = ok(&src);
    assert!(!d.iter().any(|x| x.message.contains("load-server-state-from-file")), "{d:?}");
}
