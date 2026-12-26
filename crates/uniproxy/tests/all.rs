//! The integration tests of the crate, in one program: every program of its own would take
//! seconds to link. `scripts/check-tests.sh` tells about a file that is missing here.

mod on_demand;
mod acme_providers;
mod acme;
mod route_server_state;
mod listener_proto;
mod acme_ca;
mod add_server;
mod admin;
mod admin_tls;
mod after_crash;
mod cert_dirs;
mod cert_pairs;
mod certs;
mod cli;
mod client_ca;
mod command_sockets;
mod client_ocsp;
mod close_spread;
mod default_cert;
mod dns;
mod do_log;
mod tcp_response;
mod tcp_do_log;
mod loggers;
mod site_loggers;
mod tcp_inspect;
mod tcp_response_fetch;
mod cache_disk;
mod capture_cookie;
mod do_resolve;
#[allow(dead_code)]
#[path = "../../uniproxy-http/tests/support/h2c.rs"]
mod h2c;

/// The HTTP/2 client above reads a timeout through this (it is a helper of uniproxy-http's tests).
#[allow(dead_code)]
fn is_late(e: &std::io::Error) -> bool {
    matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
}
mod failed_connections;
mod checkcache;
mod global_vars;
mod http3;
mod keep_alive;
mod keylog;
mod listen_more;
mod lists;
mod log_forward;
mod mail_alerts;
mod master;
mod master_cli;
mod mirror;
#[cfg(target_os = "linux")]
mod marks;
mod mmdb;
mod peers;
mod peers_bulk;
mod peers_memory;
mod peers_shards;
mod peers_show;
#[allow(dead_code)]
#[path = "../../uniproxy-core/tests/support/dns.rs"]
mod name_server;
mod ring_log;
mod run_identity;
mod server_socket;
mod site_logs;
mod stderr;
mod support;
mod tcp_checks;
mod tcp_instead;
mod tcp_log;
mod stick_log;
mod tcp_stick;
mod tcp_stick_match;
mod tcp_pool_limits;
mod tcp_routes;
mod tcp_content_negation;
mod import_tables;
mod crt_lists_https;
mod tcp_crt_lists;
mod tcp_tls;
mod tcp_tls_facts;
mod tls_internal;
mod tracing;
mod external_check;
mod socket_stats;
mod track;
mod udp;
mod reload_listeners;
mod server_state;
mod start_options;
mod start_order;
mod stats_file;
mod stats_page;
mod shutdown;
mod shutdown_frontend;
mod spoe;
mod spread;
mod unix;
mod vrrp;

/// The client for HTTP/3 that the tests of uniproxy-http have.
#[allow(dead_code)]
#[path = "../../uniproxy-http/tests/support/h3c.rs"]
mod h3c;
mod jwt_certs;
