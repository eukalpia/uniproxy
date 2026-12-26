//! Fetches of the keyword tables of `reference/haproxy/doc/configuration.txt` (7.3.2 to 7.3.6)
//! that the fetch table in `fetch.rs` does not implement. No generator exists: when a fetch is
//! implemented, remove its line here (`fetch_table.rs` checks the two lists do not overlap).

/// (fetch name, reason). Names are the spec keywords without arguments.
#[rustfmt::skip]
pub const NOT_IMPLEMENTED: &[(&str, &str)] = &[
    ("cpu_usage_grp", "needs ctx: scheduler statistics (not in Ctx)"),
    ("cpu_usage_proc", "needs ctx: scheduler statistics (not in Ctx)"),
    ("cpu_usage_thr", "needs ctx: scheduler statistics (not in Ctx)"),
    ("term_events", "needs ctx: rule engine, unique-id or stream wait state (not in Ctx)"),
    ("dump_all_vars", "needs variable enumeration (Ctx::var is per name)"),
    ("fe_defbe", "needs ctx: frontend configuration (name, id, default backend, timeouts)"),
    ("bs.debug_str", "needs ctx: transaction and stream state (not in Ctx)"),
    ("bs.hdng.fixed", "a message that a hardening rule would refuse is refused by the parser before there is a stream; there are no profiles"),
    ("bs.hdng.found", "a message that a hardening rule would refuse is refused by the parser before there is a stream; there are no profiles"),
    ("fs.debug_str", "needs ctx: transaction and stream state (not in Ctx)"),
    ("fs.hdng.fixed", "a message that a hardening rule would refuse is refused by the parser before there is a stream; there are no profiles"),
    ("fs.hdng.found", "a message that a hardening rule would refuse is refused by the parser before there is a stream; there are no profiles"),
    ("ssl_bc_early_exporter_secret", "rustls does not derive the early exporter secret"),
    ("ssl_bc_npn", "NPN is not supported: rustls implements ALPN only"),
    ("ssl_bc_server_random", "rustls does not expose the handshake random values"),
    ("ssl_bc_session_id", "rustls does not expose the TLS session ID or master secret"),
    ("ssl_bc_unique_id", "rustls does not expose the TLS unique channel binding"),
    ("ssl_fc_early_exporter_secret", "rustls does not derive the early exporter secret"),
    ("ssl_fc_npn", "NPN is not supported: rustls implements ALPN only"),
    ("ssl_fc_server_random", "rustls does not expose the handshake random values"),
    ("ssl_fc_session_id", "rustls does not expose the TLS session ID or master secret"),
    ("ssl_fc_unique_id", "rustls does not expose the TLS unique channel binding"),
    ("internal.htx.data", "internal HTX representation, not applicable"),
    ("internal.htx.free", "internal HTX representation, not applicable"),
    ("internal.htx.free_data", "internal HTX representation, not applicable"),
    ("internal.htx.has_eom", "internal HTX representation, not applicable"),
    ("internal.htx.nbblks", "internal HTX representation, not applicable"),
    ("internal.htx.size", "internal HTX representation, not applicable"),
    ("internal.htx.used", "internal HTX representation, not applicable"),
    ("internal.htx_blk.size", "internal HTX representation, not applicable"),
    ("internal.htx_blk.type", "internal HTX representation, not applicable"),
    ("internal.htx_blk.data", "internal HTX representation, not applicable"),
    ("internal.htx_blk.hdrname", "internal HTX representation, not applicable"),
    ("internal.htx_blk.hdrval", "internal HTX representation, not applicable"),
    ("internal.htx_blk.start_line", "internal HTX representation, not applicable"),
    ("internal.strm.is_htx", "internal HTX representation, not applicable"),
];
