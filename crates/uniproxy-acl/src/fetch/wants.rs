//! What the compiled rules read of the TLS handshakes, and of what a request costs. A fetch that needs the ClientHello, a
//! certificate chain, the name sent to the backend or the name of the certificate says so when
//! its expression is compiled. The configuration passes the result on to the TLS layer, which
//! keeps those bytes for the handshakes only when something reads them. Nothing is kept for a
//! configuration that reads none of them.

use std::sync::atomic::{AtomicBool, Ordering};

static CLIENT_HELLO: AtomicBool = AtomicBool::new(false);
static CHAINS: AtomicBool = AtomicBool::new(false);
static SERVER_NAME: AtomicBool = AtomicBool::new(false);
static CERT_NAME: AtomicBool = AtomicBool::new(false);
static TASK_COST: AtomicBool = AtomicBool::new(false);

/// What the compiled expressions have read so far.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Wanted {
    pub client_hello: bool,
    /// The client's or the backend's certificate chain.
    pub chains: bool,
    pub server_name: bool,
    pub cert_name: bool,
    /// What the tasks cost, which the event loop then measures.
    pub task_cost: bool,
}

/// Notes that an expression reads the fetch `name`. Other names are not kept.
pub(crate) fn note(name: &str) {
    let flag = match name {
        "ssl_fc_cipherlist_bin" | "ssl_fc_cipherlist_hex" | "ssl_fc_cipherlist_str" | "ssl_fc_cipherlist_xxh"
        | "ssl_fc_ecformats_bin" | "ssl_fc_eclist_bin" | "ssl_fc_extlist_bin" | "ssl_fc_sigalgs_bin"
        | "ssl_fc_supported_versions_bin" | "ssl_fc_protocol_hello_id" => &CLIENT_HELLO,
        "ssl_c_chain_der" | "ssl_c_r_dn" | "ssl_s_chain_der" | "ssl_s_der" | "ssl_s_i_dn" | "ssl_s_s_dn"
        | "ssl_s_key_alg" | "ssl_s_notafter" | "ssl_s_notbefore" | "ssl_s_serial" | "ssl_s_sha1" | "ssl_s_sig_alg"
        | "ssl_s_version" => &CHAINS,
        "ssl_bc_sni" => &SERVER_NAME,
        "ssl_fc_crtname" => &CERT_NAME,
        "cpu_calls" | "cpu_ns_tot" | "cpu_ns_avg" | "lat_ns_tot" | "lat_ns_avg" => &TASK_COST,
        _ => return,
    };
    flag.store(true, Ordering::Relaxed);
}

/// Notes that a rule reads the certificate chain of the client.
pub fn want_chains() {
    CHAINS.store(true, Ordering::Relaxed);
}

/// What has been read so far, by any compiled expression of the process.
pub fn wanted() -> Wanted {
    Wanted {
        client_hello: CLIENT_HELLO.load(Ordering::Relaxed),
        chains: CHAINS.load(Ordering::Relaxed),
        server_name: SERVER_NAME.load(Ordering::Relaxed),
        cert_name: CERT_NAME.load(Ordering::Relaxed),
        task_cost: TASK_COST.load(Ordering::Relaxed),
    }
}
