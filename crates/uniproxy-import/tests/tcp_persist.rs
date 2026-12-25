//! `use-server`, `force-persist`, `option persist` and `option redispatch` of a TCP backend: they
//! become the pins of the listener, as they are for HTTP.

use crate::common;
use common::*;

const PG: &str = "frontend pg\n\
    \x20   bind :5432\n\
    \x20   mode tcp\n\
    \x20   default_backend db\n\
    backend db\n\
    \x20   mode tcp\n\
    \x20   balance first\n\
    \x20   server d1 10.0.1.1:5432 check\n\
    \x20   server d2 10.0.1.2:5432 check\n";

#[test]
fn use_server_of_a_tcp_backend_becomes_the_pin_of_the_listener() {
    let src = PG.replace("    server d1", "    use-server d2 if { src 10.0.0.0/8 }\n    server d1");
    let (cfg, _) = ok(&src);
    let l = &cfg.tcp[0];
    assert_eq!(l.pool.use_server.len(), 1);
    assert_eq!(l.pool.use_server[0].server, "d2");
    assert!(l.pool.use_server[0].cond.as_deref().is_some_and(|c| c.starts_with("if ")), "{:?}", l.pool.use_server);
}

#[test]
fn option_persist_force_persist_and_redispatch_are_kept() {
    let src = PG.replace(
        "    server d1",
        "    option persist\n    option redispatch\n    force-persist if { src 10.0.0.0/8 }\n    server d1",
    );
    let (cfg, _) = ok(&src);
    let l = &cfg.tcp[0];
    assert!(l.pool.persist);
    // `option redispatch` alone is the last retry, as HAProxy has it.
    assert_eq!(l.pool.redispatch, Some(-1));
    assert_eq!(l.pool.force_persist.len(), 1);
    assert!(l.pool.force_persist[0].starts_with("if "), "{:?}", l.pool.force_persist);
}

#[test]
fn ignore_persist_in_tcp_is_said_to_do_nothing() {
    let src = PG.replace("    server d1", "    ignore-persist if { src 10.0.0.0/8 }\n    server d1");
    let (cfg, d) = ok(&src);
    assert!(cfg.tcp[0].pool.force_persist.is_empty());
    assert!(d.iter().any(|x| x.message.contains("ignore-persist")), "{d:?}");
}
