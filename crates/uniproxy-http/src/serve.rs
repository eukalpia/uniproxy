//! Accepting clients: the listeners' accept loops, connection limits, the TLS configuration
//! per site, and the PROXY protocol header.

use std::rc::Rc;

use uniproxy_addr::Addr;
use uniproxy_core::proxy_accept::{Ends, read_client_header};
use uniproxy_rt::{self as rt, LocalAccept};

use crate::client_conn::ClientConn;
use crate::h1::serve_connection;
use crate::service::Worker;

/// Accept loop for one plain-HTTP listener on the current thread.
pub async fn serve_http(accept: LocalAccept, worker: Rc<Worker>) {
    serve_http_with(accept, worker, false).await
}

/// [`serve_http`]; with `proxy_protocol` every client sends a PROXY protocol header first
/// (`listen.http.proxy_protocol: accept`), and its source address is the client address
/// that rules and logs see. Clients without a valid header are closed.
pub async fn serve_http_with(accept: LocalAccept, worker: Rc<Worker>, proxy_protocol: bool) {
    let _alive = rt::AcceptLoop::enter();
    while let Some(Ok((client, peer))) = accept.accept_until_shutdown().await {
        let place = worker.svc.gate(false).enter().await;
        let since = rt::now();
        let w = worker.clone();
        rt::spawn(async move {
            let _place = place;
            let Some(ends) = ends_of(&client, peer, proxy_protocol, &w).await else { return };
            let conn = ClientConn { announced: proxy_protocol, ready: rt::now(), ..ClientConn::plain(ends, since) };
            serve_connection(client, conn, &w).await
        });
    }
}

/// Accept loop for one HTTPS listener: TLS handshake (bounded by the head timeout),
/// then the same request loop as plain HTTP, with `X-Forwarded-Proto: https` and the
/// SNI/Host consistency check.
pub async fn serve_https(accept: LocalAccept, worker: Rc<Worker>, tls: std::sync::Arc<TlsConfigs>) {
    serve_https_with(accept, worker, tls, false).await
}

/// [`serve_https`] with the PROXY protocol header option of [`serve_http_with`].
pub async fn serve_https_with(
    accept: LocalAccept,
    worker: Rc<Worker>,
    tls: std::sync::Arc<TlsConfigs>,
    proxy_protocol: bool,
) {
    let _alive = rt::AcceptLoop::enter();
    while let Some(Ok((tcp, peer))) = accept.accept_until_shutdown().await {
        let place = worker.svc.gate(true).enter().await;
        let since = rt::now();
        let (w, tls) = (worker.clone(), tls.clone());
        rt::spawn(async move {
            let _place = place;
            let Some(ends) = ends_of(&tcp, peer, proxy_protocol, &w).await else { return };
            let limit = w.svc.opts.head_timeout;
            let Ok(client) = uniproxy_tls::TlsStream::accept_with(tcp, |sni| tls.for_sni(sni), limit).await else { return };
            let h2 = client.alpn() == Some(b"h2");
            let conn = ClientConn {
                tls: Some(client.sni().map(str::to_owned)),
                alpn: match client.alpn() {
                    Some(b"h2") => Some(b"h2"),
                    Some(b"http/1.1") => Some(b"http/1.1"),
                    _ => None,
                },
                h2,
                cert: client.peer_cert_der().map(|c| c.as_ref().to_vec()),
                session: client.negotiated().map(crate::ctx::session_of),
                shown: client.presented().cloned(),
                announced: proxy_protocol,
                ready: rt::now(),
                ..ClientConn::plain(ends, since)
            };
            if h2 && w.svc.opts.h2_enabled {
                crate::h2::serve_h2(client, rt::small_buf_pool().get(), conn, w).await;
            } else {
                serve_connection(client, conn, &w).await;
            }
        });
    }
}

/// The TLS server configurations of the HTTPS listener: the default one, and one per site with
/// client authentication, chosen by SNI after the ClientHello.
pub struct TlsConfigs {
    default: std::sync::Arc<rustls::ServerConfig>,
    /// Exact host names, lowercase.
    exact: std::collections::HashMap<String, std::sync::Arc<rustls::ServerConfig>>,
    /// `*.suffix` hosts: (".suffix", config).
    wildcard: Vec<(String, std::sync::Arc<rustls::ServerConfig>)>,
}

impl TlsConfigs {
    pub fn new(default: std::sync::Arc<rustls::ServerConfig>) -> TlsConfigs {
        TlsConfigs { default, exact: Default::default(), wildcard: Vec::new() }
    }

    /// Uses `cfg` for SNI `host` (`*.example.com` covers one label).
    pub fn add(&mut self, host: &str, cfg: std::sync::Arc<rustls::ServerConfig>) {
        match host.strip_prefix('*') {
            Some("") => self.default = cfg,
            Some(suffix) => self.wildcard.push((suffix.to_ascii_lowercase(), cfg)),
            None => {
                self.exact.insert(host.to_ascii_lowercase(), cfg);
            }
        }
    }

    pub(crate) fn for_sni(&self, sni: Option<&str>) -> std::sync::Arc<rustls::ServerConfig> {
        let Some(name) = sni.map(str::to_ascii_lowercase) else { return self.default.clone() };
        if let Some(c) = self.exact.get(&name) {
            return c.clone();
        }
        for (suffix, c) in &self.wildcard {
            if let Some(label) = name.strip_suffix(suffix.as_str())
                && !label.is_empty()
                && !label.contains('.')
            {
                return c.clone();
            }
        }
        self.default.clone()
    }
}

/// The ends of a new connection: those of the socket, or with `proxy_protocol` what the PROXY
/// header says that the client sent first (read within the head timeout). `None` closes the
/// connection.
async fn ends_of(client: &rt::TcpStream, peer: Addr, proxy_protocol: bool, w: &Rc<Worker>) -> Option<Ends> {
    let ends = Ends { client: peer, local: client.bound_to() };
    match proxy_protocol {
        true => read_client_header(client, ends, w.svc.opts.head_timeout).await,
        false => Some(ends),
    }
}
