//! `disabled` and `enabled` of a proxy section. HAProxy keeps the last one of the two, and a
//! section takes the `disabled` of its `defaults` (proxy.c, cfgparse-listen.c proxy_parse_enabled).
//! A disabled section starts nothing, so its route is not in the configuration.

use crate::common::*;
use uniproxy_config::model::*;

const BACK: &str = "backend db\n    mode tcp\n    server d1 10.0.1.1:5432\n";

/// A TCP frontend on `port` with the given lines, and the backend `db`.
fn front(name: &str, port: u16, lines: &str) -> String {
    format!("frontend {name}\n    bind :{port}\n    mode tcp\n{lines}    default_backend db\n")
}

fn ports(cfg: &Config) -> Vec<Address> {
    cfg.tcp.iter().map(|l| l.listen.clone()).collect()
}

#[test]
fn a_disabled_section_is_skipped_with_a_warning() {
    let src = format!("{}{}{BACK}", front("off", 5001, "    disabled\n"), front("on", 5002, ""));
    let (cfg, d) = ok(&src);
    assert_eq!(ports(&cfg), [Address::Any { port: 5002 }]);
    assert!(has_warning(&d, line_of(&src, "    disabled"), "пропущена"), "{d:#?}");
}

#[test]
fn enabled_after_disabled_in_a_section_enables_it() {
    let src = format!("{}{BACK}", front("x", 5001, "    disabled\n    enabled\n"));
    let (cfg, _) = ok(&src);
    assert_eq!(ports(&cfg), [Address::Any { port: 5001 }]);
}

#[test]
fn disabled_after_enabled_in_a_section_disables_it() {
    let src = format!("{}{}{BACK}", front("off", 5001, "    enabled\n    disabled\n"), front("on", 5002, ""));
    let (cfg, _) = ok(&src);
    assert_eq!(ports(&cfg), [Address::Any { port: 5002 }]);
}

#[test]
fn a_section_inherits_disabled_from_defaults_and_enabled_reverts_it() {
    // Listeners with their own servers: a disabled backend would not be found by a frontend.
    let defaults = "defaults\n    mode tcp\n    disabled\n";
    let listen = |name: &str, port: u16, lines: &str| format!("listen {name}\n    bind :{port}\n{lines}    server d1 10.0.1.1:5432\n");
    let src = format!("{defaults}{}{}", listen("off", 5001, ""), listen("on", 5002, "    enabled\n"));
    let (cfg, _) = ok(&src);
    assert_eq!(ports(&cfg), [Address::Any { port: 5002 }]);
}

fn line_of(src: &str, start: &str) -> usize {
    src.lines().position(|l| l.starts_with(start)).unwrap() + 1
}

#[test]
fn a_disabled_backend_stays_known_to_its_frontend_with_its_servers_in_maintenance() {
    let back = "backend db\n    mode tcp\n    disabled\n    server d1 10.0.1.1:5432\n    server d2 10.0.1.2:5432 enabled\n";
    let src = format!("{}{back}", front("on", 5002, ""));
    let (cfg, d) = ok(&src);
    assert_eq!(ports(&cfg), [Address::Any { port: 5002 }]);
    let b = &cfg.tcp[0].pool.backends;
    assert!(b.iter().all(|s| s.disabled), "every server of a disabled backend is in maintenance: {b:#?}");
    assert!(has_warning(&d, line_of(&src, "    disabled"), "503"), "{d:#?}");
}

#[test]
fn a_backend_disabled_by_defaults_is_kept_too() {
    let defaults = "defaults\n    mode tcp\n    disabled\n";
    let src = format!("{defaults}{}backend db\n    server d1 10.0.1.1:5432\n", front("on", 5002, "    enabled\n"));
    let (cfg, _) = ok(&src);
    assert!(cfg.tcp[0].pool.backends.iter().all(|s| s.disabled));
}
