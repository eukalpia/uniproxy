//! The TLS of a `bind` line: which certificates clients get, whom it asks for one, and for a TCP
//! frontend the whole block `tls` of its listener.

use std::path::PathBuf;

use uniproxy_config::model::{CertRef, ClientAuth, TcpTls};

use crate::interp::{Bind, CertSource, Ctx};

impl CertSource {
    pub(super) fn path(&self) -> &str {
        match self {
            CertSource::File(p) | CertSource::Dir(p) | CertSource::CrtList(p) | CertSource::Default(p) => p,
            CertSource::Pair { cert, .. } => cert,
            CertSource::Acme(section) => section,
        }
    }

    /// Whether the source is a certificate file (or a directory of them): a `crt-list` is read by
    /// UniProxy, and what ACME issues has no file.
    fn is_file(&self) -> bool {
        !matches!(self, CertSource::CrtList(_) | CertSource::Acme(_))
    }

    /// The source as the configuration names it.
    pub(super) fn cert_ref(&self) -> CertRef {
        match self {
            CertSource::Pair { cert, key, .. } => CertRef::Pair { cert: PathBuf::from(cert), key: PathBuf::from(key) },
            other => CertRef::Path(PathBuf::from(other.path())),
        }
    }
}

/// The certificate for clients that ask for no known name: that of `default-crt`, else the first
/// one, and none under `strict-sni`. None as well when a `crt-list` comes first: then it is the
/// certificate of the first line, which UniProxy takes when it is told of no other.
pub(super) fn default_cert(b: &Bind, cx: &mut Ctx<'_>) -> Option<CertRef> {
    let files = file_sources(b);
    let explicit = files.iter().copied().find(|s| matches!(s, CertSource::Default(_) | CertSource::Pair { default: true, .. }));
    if is_strict(b) {
        if let Some(s) = explicit {
            cx.diags.warn(b.line, format!("default-crt {} и strict-sni вместе: сертификат не используется для клиентов без своего имени", s.path()));
        }
        return None;
    }
    let first = b.certs.first().filter(|s| s.is_file());
    explicit.or(first).map(CertSource::cert_ref)
}

/// The sources that are certificate files.
pub(super) fn file_sources(b: &Bind) -> Vec<&CertSource> {
    b.certs.iter().filter(|s| s.is_file()).collect()
}

/// The `crt-list` files of a bind, in order.
pub(super) fn crt_list_files(b: &Bind) -> Vec<PathBuf> {
    b.certs
        .iter()
        .filter_map(|s| match s {
            CertSource::CrtList(p) => Some(PathBuf::from(p)),
            _ => None,
        })
        .collect()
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
    if let Some((_, line)) = &b.extra.ca_verify.as_ref().filter(|_| b.extra.verify.is_none() || b.extra.ca_file.is_none()) {
        cx.diags.error(*line, "ca-verify-file нужен вместе с verify и ca-file");
        return Err(());
    }
    let (Some((required, _)), Some((ca, line_ca))) = (b.extra.verify, b.extra.ca_file.as_ref()) else { return Ok(None) };
    if ca == "@system-ca" {
        // HAProxy's warning applies: every certificate that a system CA signed is accepted here.
        cx.diags.warn(*line_ca, "bind: ca-file @system-ca принимает любой клиентский сертификат, подписанный CA системы; так делает и HAProxy");
    }
    let crl = b.extra.crl_file.as_ref().map(|(path, _)| PathBuf::from(path));
    let ca_verify = b.extra.ca_verify.as_ref().map(|(p, _)| PathBuf::from(p));
    let ignored = b.extra.ignored.map(|(ignored, _)| ignored).unwrap_or_default();
    Ok(Some(ClientAuth { ca: PathBuf::from(ca), required, crl, ca_names: b.extra.no_ca_names.is_none(), ca_verify, ignored }))
}

/// The block `tls` of a TCP listener; `None` in it: the bind has no `ssl`.
pub(super) fn of_tcp(b: &Bind, cx: &mut Ctx<'_>) -> Result<Option<TcpTls>, ()> {
    let client_auth = client_auth(b, cx)?;
    if !b.ssl {
        return Ok(None);
    }
    if b.certs.iter().any(|s| matches!(s, CertSource::Acme(_))) {
        cx.diags.error(b.line, "сертификат, который выдаёт ACME, на TCP-фронтенде не переносится: UniProxy выдаёт сертификаты сайтам");
        return Err(());
    }
    let policy = b.extra.tls_policy(b.line, cx).ok_or(())?;
    let cert = default_cert(b, cx);
    let others = file_sources(b).into_iter().map(CertSource::cert_ref).filter(|c| Some(c) != cert.as_ref()).collect();
    // The key is in the same file or in `<file>.key`, as there, unless the entry names it.
    let (cert, key) = match cert {
        Some(CertRef::Path(p)) => (Some(p), None),
        Some(CertRef::Pair { cert, key }) => (Some(cert), Some(key)),
        None => (None, None),
    };
    Ok(Some(TcpTls {
        certs: others,
        key,
        cert,
        policy,
        alpn: b.extra.alpn.clone(),
        client_auth,
        crt_lists: crt_list_files(b),
        strict_sni: is_strict(b),
    }))
}
