//! The crt-list lines and the client certificates: the line that wins the request's host says
//! whether clients must show a certificate, and the certificate has to come from the same group
//! of TLS options that the line uses. A certificate of another CA, shown in the handshake of
//! another line, does not open this host.

use uniproxy_route::{MAX_HOST_LEN, host_name};
use uniproxy_tls::ClientCert;

use super::Deciding;
use crate::client_conn::Speaks;
use crate::reply::Halt;

/// The request's host must not be served on a connection that the crt-list lines refuse. The host
/// is read as the router reads it (port, final dot and case removed), so no spelling of a name
/// gets another line's rule.
pub(super) fn crt_identity(d: &Deciding<'_>) -> Result<(), Halt> {
    // A site with client certificates is served only by its own configuration, which is group 0: a
    // handshake that a line of another group took may have checked a certificate against another CA,
    // or asked for none.
    if let Some(tls) = &d.conn.tls
        && tls.group != 0
        && d.w.svc.client_auth.get(d.site.index()).is_some_and(Option::is_some)
    {
        return Err(d.error(None, 421));
    }
    let Some(shared) = d.w.svc.frontend(d.conn.front).crt.as_ref() else { return Ok(()) };
    // Nothing to check when no line asks for a certificate.
    if !shared.asks_client_cert() {
        return Ok(());
    }
    let mut buf = [0u8; MAX_HOST_LEN];
    let Some(name) = host_name(d.target.host, &mut buf).and_then(|n| std::str::from_utf8(n).ok()) else {
        return Err(d.error(None, 421));
    };
    // A handshake for this very name already used the winning line (HTTP/3 has no such handshake).
    if let Some(tls) = &d.conn.tls
        && d.conn.speaks != Speaks::Http3
        && tls.sni.as_deref() == Some(name)
    {
        return Ok(());
    }
    let winner = shared.current().choice(Some(name));
    if winner.client == ClientCert::Never {
        return Ok(());
    }
    // HTTP/3 asks no one for a certificate.
    if d.conn.speaks == Speaks::Http3 {
        return Err(d.error(None, 421));
    }
    let Some(tls) = &d.conn.tls else {
        // Plain HTTP shows no certificate: only an optional line can be answered.
        return if winner.client == ClientCert::Required { Err(d.error(None, 421)) } else { Ok(()) };
    };
    if winner.client == ClientCert::Required && tls.cert.is_none() {
        return Err(d.error(None, 421));
    }
    if tls.cert.is_some() && tls.group != winner.group {
        return Err(d.error(None, 421));
    }
    Ok(())
}
