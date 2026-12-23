//! The integration tests of the crate, in one program: every program of its own would take
//! seconds to link. `scripts/check-tests.sh` tells about a file that is missing here.

mod acme;
mod add_server;
mod admin;
mod admin_tls;
mod cert_dirs;
mod cert_pairs;
mod certs;
mod cli;
mod close_spread;
mod default_cert;
mod dns;
mod failed_connections;
mod keep_alive;
mod lists;
mod log_forward;
mod mail_alerts;
#[allow(dead_code)]
#[path = "../../uniproxy-core/tests/support/dns.rs"]
mod name_server;
mod ring_log;
mod run_identity;
mod site_logs;
mod stderr;
mod support;
mod tcp_checks;
mod tcp_log;
mod tcp_tls;
mod unix;
