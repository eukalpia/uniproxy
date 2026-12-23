//! Frontends: `disable|enable frontend`, `set maxconn frontend`, and the process-wide limits.

use std::sync::Arc;

use uniproxy_api::{FrontendControl, RateLimit};
use uniproxy_core::gate::{Fast, Gate, Global};

/// Control of one frontend: the gate that its accept loops read.
pub(super) struct FrontendCtl(pub Arc<Gate>);

impl FrontendControl for FrontendCtl {
    fn set_enabled(&mut self, enabled: bool) -> Result<(), String> {
        self.0.set_enabled(enabled);
        Ok(())
    }

    fn set_maxconn(&mut self, value: u32) -> Result<(), String> {
        self.0.set_max_connections(value);
        Ok(())
    }

    fn shutdown(&mut self) -> Result<(), String> {
        Err("'shutdown frontend' is not implemented.\n".into())
    }
}

/// `set maxconn global <value>`: zero restores the configured value, a larger one is refused as
/// in HAProxy.
pub(super) fn set_global_maxconn(global: &Global, value: u32) -> Result<(), String> {
    global.set_max_connections(value).map_err(|_| "Value out of range.\n".into())
}

/// `set rate-limit <setting> global <value>`: zero lifts the limit. The compression rate is given
/// in kilobytes.
pub(super) fn set_rate_limit(global: &Global, setting: RateLimit, value: u32) -> Result<(), String> {
    let (what, unit) = match setting {
        RateLimit::ConnectionsGlobal => (Fast::Connections, 1),
        RateLimit::SessionsGlobal => (Fast::Sessions, 1),
        RateLimit::SslSessionsGlobal => (Fast::Tls, 1),
        RateLimit::HttpCompressionGlobal => (Fast::Compressed, 1024),
    };
    global.set_max_per_second(what, u64::from(value) * unit);
    Ok(())
}
