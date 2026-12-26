//! `stats socket` and its kin become `listen.command_sockets`.

use std::time::Duration;

use crate::common::*;
use uniproxy_config::model::{AccessLevel, SeverityOutput};

fn with_global(lines: &[&str]) -> String {
    let lines: String = lines.iter().map(|l| format!("    {l}\n")).collect();
    format!("global\n{lines}defaults\n    mode http\nfrontend web\n    bind :8080\n    default_backend app\nbackend app\n    server s1 10.0.0.1:8080\n")
}

#[test]
fn a_stats_socket_comes_across_with_its_options() {
    let (cfg, d) = ok(&with_global(&[
        "stats socket /run/haproxy/admin.sock mode 660 level admin expose-fd listeners",
        "stats socket /run/haproxy/stat.sock user haproxy gid 99 severity-output number level user",
        "stats socket ipv4@127.0.0.1:9999",
        "stats timeout 30s",
    ]));
    assert!(d.is_empty(), "{d:#?}");
    let [admin, stat, port] = cfg.listen.command_sockets.as_slice() else { panic!("{:?}", cfg.listen.command_sockets) };
    assert_eq!((admin.address.to_string().as_str(), admin.level, admin.opts.mode), ("unix:/run/haproxy/admin.sock", AccessLevel::Admin, Some(0o660)));
    assert_eq!((stat.level, stat.severity_output), (AccessLevel::User, SeverityOutput::Number));
    assert_eq!((stat.opts.user.as_deref(), stat.opts.group.as_deref(), stat.opts.mode), (Some("haproxy"), Some("99"), None));
    assert_eq!((port.address.to_string().as_str(), port.level, port.insecure), ("127.0.0.1:9999", AccessLevel::Operator, false));
    assert_eq!(cfg.api.session_timeout, Duration::from_secs(30));
}

/// It counts for the sockets of the global section too, wherever it stands; its prefix only for what follows.
#[test]
fn unix_bind_completes_them() {
    let (cfg, _) = ok(&with_global(&["stats socket /a.sock", "unix-bind prefix /run mode 600 group ops", "stats socket /b.sock mode 666"]));
    let all: Vec<_> = cfg.listen.command_sockets.iter().map(|s| (s.address.to_string(), s.opts.mode, s.opts.group.clone())).collect();
    assert_eq!(all, [("unix:/a.sock".into(), Some(0o600), Some("ops".into())), ("unix:/run/b.sock".into(), Some(0o666), Some("ops".into()))]);
}

/// The operator has decided that already. It is said all the same.
#[test]
fn a_port_for_other_machines_comes_across_with_a_warning() {
    let (cfg, d) = ok(&with_global(&["stats socket ipv4@192.168.0.1:9999 level admin", "stats socket :9998 level user"]));
    assert!(cfg.listen.command_sockets.iter().all(|s| s.insecure));
    assert!(has_warning(&d, 2, "без пароля и шифрования") && has_warning(&d, 3, "без пароля и шифрования"), "{d:#?}");
}

#[test]
fn what_does_not_come_across_is_told() {
    let (_, d) = ok(&with_global(&["stats maxconn 100", "stats calculate-max-counters off", "stats socket /a.sock thread 1 name x"]));
    for (line, what) in [(2, "stats maxconn"), (3, "calculate-max-counters"), (4, "параметр thread"), (4, "параметр name")] {
        assert!(has_warning(&d, line, what), "{line}: {d:#?}");
    }
    for (line, what) in [
        // It would be open without the encryption that was asked for.
        ("stats socket 10.0.0.1:9 ssl crt /a.pem", "ssl не переносится"),
        ("stats socket", "нужен адрес"),
        ("stats socket /a.sock level root", "level"),
        ("stats socket /a.sock severity-output loud", "severity-output"),
        ("stats socket /a.sock expose-fd all", "expose-fd"),
        ("stats socket /a.sock frobnicate", "frobnicate"),
        ("stats timeout 0", "stats timeout"),
        ("stats maxconn 0", "stats maxconn"),
        ("stats bind-process 1", "bind-process"),
    ] {
        assert!(has_error(&fail(&with_global(&[line])), 2, what), "{line}: {:#?}", fail(&with_global(&[line])));
    }
    assert!(has_error(&fail(&with_global(&["stats socket /a.sock", "stats socket /a.sock level user"])), 3, "уже занят"));
}
