//! `tune.rcvbuf.*`, `tune.sndbuf.*` and `tune.notsent-lowat.*`: frontend and client are the
//! accepted connections, backend and server the connections to servers.

use crate::common;
use common::*;
use uniproxy_config::model::{Config, SocketSide};

fn with_global(lines: &[&str]) -> String {
    let mut s = String::from("global\n");
    for l in lines {
        s.push_str("    ");
        s.push_str(l);
        s.push('\n');
    }
    s.push_str("defaults\n    mode http\nfrontend web\n    bind :8080\n    default_backend app\nbackend app\n    server s1 10.0.0.1:8080\n");
    s
}

fn sides(cfg: &Config) -> (SocketSide, SocketSide) {
    (cfg.limits.sockets.client, cfg.limits.sockets.server)
}

#[test]
fn frontend_and_backend_name_the_client_and_server_sides() {
    let (cfg, _) = ok(&with_global(&[
        "tune.rcvbuf.frontend 64k",
        "tune.sndbuf.frontend 128k",
        "tune.rcvbuf.backend 256k",
        "tune.sndbuf.server 512k",
    ]));
    let (client, server) = sides(&cfg);
    assert_eq!(client.rcvbuf, Some(64 * 1024));
    assert_eq!(client.sndbuf, Some(128 * 1024));
    assert_eq!(server.rcvbuf, Some(256 * 1024));
    assert_eq!(server.sndbuf, Some(512 * 1024));
}

#[test]
fn notsent_lowat_has_its_own_side_setting() {
    let (cfg, _) = ok(&with_global(&["tune.notsent-lowat.client 16k", "tune.notsent-lowat.server 4k"]));
    let (client, server) = sides(&cfg);
    assert_eq!(client.notsent_lowat, Some(16 * 1024));
    assert_eq!(server.notsent_lowat, Some(4 * 1024));
}

#[test]
fn a_buffer_out_of_bounds_becomes_the_nearest_one_with_a_warning() {
    let (cfg, d) = ok(&with_global(&["tune.sndbuf.client 1k", "tune.rcvbuf.server 1g"]));
    assert_eq!(sides(&cfg).0.sndbuf, Some(4 * 1024));
    assert_eq!(sides(&cfg).1.rcvbuf, Some(16 * 1024 * 1024));
    assert!(has_warning(&d, 2, "sndbuf") && has_warning(&d, 3, "rcvbuf"), "{d:#?}");
}

#[test]
fn sizes_are_bytes_without_a_unit_and_zero_leaves_them_to_the_system() {
    let (cfg, d) = ok(&with_global(&["tune.rcvbuf.client 65536", "tune.sndbuf.client 0", "tune.notsent-lowat.client 0"]));
    assert_eq!(sides(&cfg).0, SocketSide { rcvbuf: Some(65_536), ..SocketSide::default() });
    assert!(d.is_empty(), "{d:#?}");
}

#[test]
fn what_is_not_a_size_is_an_error_at_its_line() {
    let d = fail(&with_global(&["tune.sndbuf.client lots", "tune.rcvbuf.client", "tune.http.maxhdr 1k"]));
    for line in [2, 3, 4] {
        assert!(has_error(&d, line, "tune."), "{line}: {d:#?}");
    }
}
