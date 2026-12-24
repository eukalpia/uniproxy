//! What the handshakes keep for the rules. A rule that reads a ClientHello, a certificate chain,
//! the name sent to a backend or the name of the certificate says so when it is compiled
//! (uniproxy-acl), and the configuration sets it here. Until then a handshake keeps none of it.

use std::sync::atomic::{AtomicBool, Ordering};

/// What a handshake keeps beyond what the proxy needs for itself.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Keep {
    /// The ClientHello as the client sent it (`ssl_fc_cipherlist_*`, `ssl_fc_extlist_bin`, ...).
    pub client_hello: bool,
    /// The certificate chains: the client's, and the backend server's (`ssl_c_chain_der`,
    /// `ssl_c_r_dn`, `ssl_s_*`).
    pub certs: bool,
    /// The name sent to a backend server (`ssl_bc_sni`).
    pub server_name: bool,
    /// The name of the certificate that was chosen (`ssl_fc_crtname`).
    pub cert_name: bool,
}

static CLIENT_HELLO: AtomicBool = AtomicBool::new(false);
static CERTS: AtomicBool = AtomicBool::new(false);
static SERVER_NAME: AtomicBool = AtomicBool::new(false);
static CERT_NAME: AtomicBool = AtomicBool::new(false);

/// Sets what the handshakes keep from now on.
pub fn set_keep(keep: Keep) {
    CLIENT_HELLO.store(keep.client_hello, Ordering::Relaxed);
    CERTS.store(keep.certs, Ordering::Relaxed);
    SERVER_NAME.store(keep.server_name, Ordering::Relaxed);
    CERT_NAME.store(keep.cert_name, Ordering::Relaxed);
}

/// What the handshakes keep now.
pub fn kept() -> Keep {
    Keep {
        client_hello: CLIENT_HELLO.load(Ordering::Relaxed),
        certs: CERTS.load(Ordering::Relaxed),
        server_name: SERVER_NAME.load(Ordering::Relaxed),
        cert_name: CERT_NAME.load(Ordering::Relaxed),
    }
}
