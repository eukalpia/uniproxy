//! TLS of a `peers` section. Both directions are mutual: this machine presents its certificate
//! and requires one from the other side, signed by the CA of the section.

use std::path::Path;
use std::sync::Arc;

use uniproxy_config::model::PeersTls;
use uniproxy_tls::{CertStore, ClientAuthPem, ClientConfig, ClientOptions, RootsChoice, ServerConfig, TlsParams, client_config_with, server_config_params};

/// The configurations of one section: how it accepts a connection, and how it makes one.
pub(super) struct Tls {
    pub(super) server: Arc<ServerConfig>,
    pub(super) client: Arc<ClientConfig>,
    /// `any_name`: a certificate of the CA is enough for any member, and the name is not checked.
    pub(super) any_name: bool,
}

/// Reads the files of `t` (relative paths are taken from the directory of the configuration) and
/// builds both configurations. Fails with the file that is wrong.
pub(super) fn load(t: &PeersTls, dir: Option<&Path>) -> Result<Tls, String> {
    let read = |p: &Path| -> Result<Vec<u8>, String> {
        let full = match dir {
            Some(d) if p.is_relative() => d.join(p),
            _ => p.to_path_buf(),
        };
        const MAX_PEER_TLS_FILE: u64 = 64 << 20;
        uniproxy_io::file::read_whole(&full, MAX_PEER_TLS_FILE)
            .map_err(|e| format!("peers tls: {}: {e}", full.display()))
    };
    let cert = read(&t.cert)?;
    let key = read(&t.key)?;
    let ca = read(&t.ca)?;
    let store = CertStore::from_pem(&cert, &key).map_err(|e| format!("peers tls: {}: {e}", t.cert.display()))?;
    let params = TlsParams::default();
    let server = server_config_params(Arc::new(store), &[], &params, Some(ClientAuthPem { ca_pem: &ca, required: true, crl_pem: None, verify_pem: None, ignored: Default::default() }))
        .map_err(|e| format!("peers tls: {e}"))?;
    let client = client_config_with(ClientOptions {
        roots: RootsChoice::CustomCaPem(ca),
        identity: Some((cert, key)),
        ..ClientOptions::default()
    })
    .map_err(|e| format!("peers tls: {e}"))?;
    Ok(Tls { server, client, any_name: t.any_name })
}

/// Whether `ip` is one that only this machine or its own network reaches. A section with a member
/// on any other address and no TLS gets a warning: its tables go in the clear.
pub(super) fn private(ip: std::net::IpAddr) -> bool {
    match ip.to_canonical() {
        std::net::IpAddr::V4(v) => v.is_loopback() || v.is_private() || v.is_link_local(),
        std::net::IpAddr::V6(v) => v.is_loopback() || (v.segments()[0] & 0xfe00) == 0xfc00 || (v.segments()[0] & 0xffc0) == 0xfe80,
    }
}
