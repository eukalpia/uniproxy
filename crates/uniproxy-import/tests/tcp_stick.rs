//! `stick` lines of a TCP backend: they become the `stick` of the listener, and they name the
//! table of the backend, as in HTTP.

use crate::common;
use common::*;

const PG: &str = "frontend pg\n\
    \x20   bind :5432\n\
    \x20   mode tcp\n\
    \x20   default_backend db\n\
    backend db\n\
    \x20   mode tcp\n\
    \x20   balance first\n\
    \x20   stick-table type ip size 1k expire 30m store server_id\n\
    \x20   stick on src\n\
    \x20   server d1 10.0.1.1:5432 check\n\
    \x20   server d2 10.0.1.2:5432 check\n";

#[test]
fn stick_on_in_a_tcp_backend_becomes_the_stick_of_the_listener() {
    let (cfg, _) = ok(PG);
    let l = &cfg.tcp[0];
    let texts: Vec<&str> = l.pool.stick.iter().map(|r| r.text.as_str()).collect();
    assert_eq!(texts, ["on src table db"]);
    assert!(cfg.stick_tables.iter().any(|t| t.name == "db"), "the table of the backend is kept");
}

#[test]
fn stick_match_and_store_request_are_kept_in_their_order() {
    let src = PG.replace("    stick on src\n", "    stick match src\n    stick store-request src if !{ src 10.0.0.0/8 }\n");
    let (cfg, _) = ok(&src);
    let texts: Vec<&str> = cfg.tcp[0].pool.stick.iter().map(|r| r.text.as_str()).collect();
    assert_eq!(texts[0], "match src table db");
    assert!(texts[1].starts_with("store-request src table db"), "{texts:?}");
}

#[test]
fn store_response_in_a_tcp_backend_is_an_error_at_its_line() {
    let src = PG.replace("    stick on src\n", "    stick store-response src\n");
    let line = src.lines().position(|l| l.contains("store-response")).unwrap() + 1;
    let d = fail(&src);
    assert!(has_error(&d, line, "store-response"), "{d:?}");
}
