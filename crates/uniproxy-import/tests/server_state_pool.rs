//! `load-server-state-from-file local` and `server-state-file-name` of a backend: its routes take
//! the state of their servers from the file of their own; `none` and `global` are the other two.

use crate::common::*;
use std::path::PathBuf;
use uniproxy_config::model::PoolState;

fn src(backend: &str) -> String {
    format!(
        "global\n\
         \x20   server-state-base /etc/haproxy/states\n\
         frontend web\n\
         \x20   bind :8080\n\
         \x20   mode http\n\
         \x20   acl h hdr(host) -i a.example.com\n\
         \x20   use_backend app if h\n\
         backend app\n\
         \x20   mode http\n\
         {backend}\
         \x20   server s1 10.0.0.1:8080\n"
    )
}

fn pool_state(backend: &str) -> PoolState {
    let (cfg, _) = ok(&src(backend));
    only_proxy(&cfg, "a.example.com").server_state
}

#[test]
fn local_takes_the_file_named_with_server_state_file_name_under_the_base() {
    let state = pool_state("    load-server-state-from-file local\n    server-state-file-name app.state\n");
    assert_eq!(state, PoolState::File(PathBuf::from("/etc/haproxy/states/app.state")));
}

#[test]
fn local_without_a_name_takes_the_backend_name() {
    assert_eq!(pool_state("    load-server-state-from-file local\n"), PoolState::File(PathBuf::from("/etc/haproxy/states/app")));
    assert_eq!(pool_state("    load-server-state-from-file local\n    server-state-file-name use-backend-name\n"), PoolState::File(PathBuf::from("/etc/haproxy/states/app")));
}

#[test]
fn none_is_off_and_no_directive_is_the_global_file() {
    assert_eq!(pool_state("    load-server-state-from-file none\n"), PoolState::Off);
    assert_eq!(pool_state("    load-server-state-from-file global\n"), PoolState::Global);
    assert_eq!(pool_state(""), PoolState::Global);
}

#[test]
fn an_absolute_file_name_is_kept_as_it_is() {
    let state = pool_state("    load-server-state-from-file local\n    server-state-file-name /var/state/app\n");
    assert_eq!(state, PoolState::File(PathBuf::from("/var/state/app")));
}

#[test]
fn a_wrong_value_is_an_error_with_its_line() {
    let d = fail(&src("    load-server-state-from-file sometimes\n"));
    assert!(has_error(&d, 10, "global, local или none"), "{d:#?}");
}
