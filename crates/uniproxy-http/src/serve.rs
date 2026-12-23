//! Accepting clients: the listeners' accept loops, connection limits, the TLS configuration
//! per site, and the PROXY protocol header.

use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use uniproxy_rt::{self as rt, LocalAccept};

use crate::client_conn::ClientConn;
use crate::h1::serve_connection;
use crate::service::Worker;
use uniproxy_rt::note;

/// Accept loop for one plain-HTTP listener on the current thread.
pub async fn serve_http(accept: LocalAccept, worker: Rc<Worker>) {
    serve_http_with(accept, worker, false).await
}

/// [`serve_http`]; with `proxy_protocol` every client sends a PROXY protocol header first
/// (`listen.http.proxy_protocol: accept`), and its source address is the client address
/// that rules and logs see. Clients without a valid header are closed.
pub async fn serve_http_with(accept: LocalAccept, worker: Rc<Worker>, proxy_protocol: bool) {
    // Diagnostics: UNIPROXY_DEBUG_ACCEPTS=1 prints this thread's accepted connections.
    let debug = std::env::var_os("UNIPROXY_DEBUG_ACCEPTS").is_some();
    let accepted = Rc::new(std::cell::Cell::new(0u64));
    if debug {
        let a = accepted.clone();
        rt::spawn(async move {
            loop {
                rt::sleep(Duration::from_secs(5)).await;
                note!("debug: thread {:?} accepted {}", std::thread::current().name(), a.get());
            }
        });
    }
    let _alive = rt::AcceptLoop::enter();
    while let Some(Ok((client, peer))) = accept.accept_until_shutdown().await {
        let place = worker.svc.gate(false).enter().await;
        accepted.set(accepted.get() + 1);
        let since = rt::now();
        let w = worker.clone();
        rt::spawn(async move {
            let _place = place;
            let peer = match client_address(&client, peer, proxy_protocol, &w).await {
                Some(p) => p,
                None => return,
            };
            let local = client.local_addr().ok();
            let conn = ClientConn { announced: proxy_protocol, ready: rt::now(), ..ClientConn::plain(peer, local, since) };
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
            let Some(peer) = client_address(&tcp, peer, proxy_protocol, &w).await else { return };
            let local = tcp.local_addr().ok();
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
                ..ClientConn::plain(peer, local, since)
            };
            if h2 {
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

/// The client address for a new connection: the socket peer, or with `proxy_protocol` the
/// source of the PROXY header the client sent first (read within the head timeout). `None`
/// closes the connection.
async fn client_address(
    client: &rt::TcpStream,
    peer: SocketAddr,
    proxy_protocol: bool,
    w: &Rc<Worker>,
) -> Option<SocketAddr> {
    if !proxy_protocol {
        return Some(peer);
    }
    let header = uniproxy_core::proxy_accept::read_client_header(client, w.svc.opts.head_timeout).await?;
    Some(header.src)
}
