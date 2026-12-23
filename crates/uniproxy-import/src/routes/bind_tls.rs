//! The TLS of a `bind` line: which certificates clients get, whom it asks for one, and for a TCP
//! frontend the whole block `tls` of its listener.

use std::path::PathBuf;

use uniproxy_config::model::{ClientAuth, TcpTls, TlsPolicy};

use crate::interp::{Bind, CertSource, Ctx, ListenTls, listen_tls};

impl CertSource {
    pub(super) fn path(&self) -> &str {
        match self {
            CertSource::File(p) | CertSource::Dir(p) | CertSource::ListLine(p) | CertSource::Default(p) => p,
        }
    }
}

/// The certificate for clients that ask for no known name: that of `default-crt`, else the first
/// one, and none under `strict-sni`.
pub(super) fn default_cert(b: &Bind, cx: &mut Ctx<'_>) -> Option<String> {
    let explicit = b.certs.iter().find(|s| matches!(s, CertSource::Default(_)));
    if is_strict(b) {
        if let Some(s) = explicit {
            cx.diags.warn(b.line, format!("default-crt {} и strict-sni вместе: сертификат не используется для клиентов без своего имени", s.path()));
        }
        return None;
    }
    explicit.or(b.certs.first()).map(|s| s.path().to_string())
}

pub(super) fn is_strict(b: &Bind) -> bool {
    b.extra.strict_sni.is_some_and(|(strict, _)| strict)
}

/// `verify` with `ca-file`.
pub(super) fn client_auth(b: &Bind, cx: &mut Ctx<'_>) -> Result<Option<ClientAuth>, ()> {
    if b.extra.verify.is_some() && !b.ssl {
        cx.diags.error(b.line, "verify в bind без ssl: клиентские сертификаты проверяются только на TLS");
        return Err(());
    }
    let (Some((required, _)), Some((ca, _))) = (b.extra.verify, b.extra.ca_file.as_ref()) else { return Ok(None) };
    Ok(Some(ClientAuth { ca: PathBuf::from(ca), required, crl: None }))
}

impl From<ListenTls> for TlsPolicy {
    fn from(t: ListenTls) -> TlsPolicy {
        TlsPolicy { min_version: t.min, max_version: t.max, tickets: t.tickets, ..TlsPolicy::default() }
    }
}

/// The block `tls` of a TCP listener; `None` in it: the bind has no `ssl`.
pub(super) fn of_tcp(b: &Bind, cx: &mut Ctx<'_>) -> Result<Option<TcpTls>, ()> {
    let client_auth = client_auth(b, cx)?;
    if !b.ssl {
        return Ok(None);
    }
    let policy = match listen_tls(&b.extra) {
        Some(Err(why)) => {
            cx.diags.error(b.line, why);
            return Err(());
        }
        Some(Ok(t)) => t.into(),
        None => TlsPolicy::default(),
    };
    let cert = default_cert(b, cx);
    let others = b.certs.iter().map(CertSource::path).filter(|path| Some(*path) != cert.as_deref());
    Ok(Some(TcpTls {
        certs: others.map(PathBuf::from).collect(),
        // The key is in the same file or in `<file>.key`, as there.
        key: None,
        cert: cert.map(PathBuf::from),
        policy,
        alpn: b.extra.alpn.clone(),
        client_auth,
    }))
}
