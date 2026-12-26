//! The keys of a TLS session (`tune.ssl.keylog`): what `SSLKEYLOGFILE` is made of. Without `tls.keylog` no context has
//! them, and the fetches have no value.

use std::borrow::Cow;

use crate::ctx::Ctx;
use crate::fact::{Fact, TlsKey};
use crate::sample::{Arg, Sample};

/// The bytes themselves.
fn raw(ctx: &dyn Ctx, which: Fact) -> Option<Sample<'_>> {
    super::bytes_fact(ctx, which).map(|key| Sample::Bin(Cow::Borrowed(key)))
}

/// In hexadecimal, as HAProxy gives the secrets of TLS 1.3.
fn hex(ctx: &dyn Ctx, which: Fact) -> Option<Sample<'_>> {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let key = super::bytes_fact(ctx, which)?;
    let text = key.iter().flat_map(|b| [DIGITS[usize::from(b >> 4)], DIGITS[usize::from(b & 15)]]).collect();
    Some(Sample::Str(Cow::Owned(text)))
}

macro_rules! keys {
    ($($name:ident = $how:ident($side:ident, $key:ident);)*) => {
        $(pub(super) fn $name<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
            $how(ctx, Fact::$side(TlsKey::$key))
        })*
    };
}

keys! {
    fc_client_random = raw(ClientKey, Random);
    fc_session_key = raw(ClientKey, Master);
    fc_client_early_traffic_secret = hex(ClientKey, ClientEarlyTraffic);
    fc_client_handshake_traffic_secret = hex(ClientKey, ClientHandshakeTraffic);
    fc_server_handshake_traffic_secret = hex(ClientKey, ServerHandshakeTraffic);
    fc_client_traffic_secret_0 = hex(ClientKey, ClientTraffic0);
    fc_server_traffic_secret_0 = hex(ClientKey, ServerTraffic0);
    fc_exporter_secret = hex(ClientKey, Exporter);
    bc_client_random = raw(ServerKey, Random);
    bc_session_key = raw(ServerKey, Master);
    bc_client_early_traffic_secret = hex(ServerKey, ClientEarlyTraffic);
    bc_client_handshake_traffic_secret = hex(ServerKey, ClientHandshakeTraffic);
    bc_server_handshake_traffic_secret = hex(ServerKey, ServerHandshakeTraffic);
    bc_client_traffic_secret_0 = hex(ServerKey, ClientTraffic0);
    bc_server_traffic_secret_0 = hex(ServerKey, ServerTraffic0);
    bc_exporter_secret = hex(ServerKey, Exporter);
}
