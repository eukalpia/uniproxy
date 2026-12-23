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
    loop {
        // At the limit: stop accepting; new clients wait in the kernel's backlog instead of
        // being refused, and are taken as soon as a slot frees.
        let Some(slot) = Slot::wait(&worker).await else { return };
        let Some(Ok((client, peer))) = accept.accept_until_shutdown().await else { return };
        accepted.set(accepted.get() + 1);
        let w = worker.clone();
        rt::spawn(async move {
            let _slot = slot;
            let peer = match client_address(&client, peer, proxy_protocol, &w).await {
                Some(p) => p,
                None => return,
            };
            let local = client.local_addr().ok();
            let conn = ClientConn { announced: proxy_protocol, ..ClientConn::plain(peer, local) };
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
    loop {
        let Some(slot) = Slot::wait(&worker).await else { return };
        let Some(Ok((tcp, peer))) = accept.accept_until_shutdown().await else { return };
        let (w, tls) = (worker.clone(), tls.clone());
        rt::spawn(async move {
            let _slot = slot;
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
                ..ClientConn::plain(peer, local)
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

/// One client connection counted against this thread's share of `max_connections`.
struct Slot(Rc<Worker>);

/// Client connections open in this process (all threads), for graceful shutdown.
static LIVE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Open client HTTP/HTTPS connections in the process.
pub fn live_connections() -> usize {
    LIVE.load(std::sync::atomic::Ordering::Acquire)
}

impl Slot {
    /// Takes one of the process-wide `limits.max_connections` slots (never above it, even
    /// with every thread racing), or `None` when full.
    fn take(w: &Rc<Worker>) -> Option<Slot> {
        use std::sync::atomic::Ordering;
        let max = w.svc.opts.max_connections as usize;
        let live = &w.svc.live;
        let mut cur = live.load(Ordering::Relaxed);
        loop {
            if cur >= max {
                return None;
            }
            match live.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => break,
                Err(now) => cur = now,
            }
        }
        w.live.set(w.live.get() + 1);
        LIVE.fetch_add(1, Ordering::AcqRel);
        Some(Slot(w.clone()))
    }

    /// Waits for a slot (polling every 10 ms while full: cheap, and only at saturation).
    /// `None` once a graceful shutdown starts.
    async fn wait(w: &Rc<Worker>) -> Option<Slot> {
        loop {
            if rt::shutdown_requested() {
                // Past any limit: what the accept loop still holds (handed connections) must be
                // served, not dropped; the loop ends when there is nothing left.
                w.svc.live.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                w.live.set(w.live.get() + 1);
                LIVE.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                return Some(Slot(w.clone()));
            }
            // Overloaded (an event loop lags by more than 500 ms): accept nothing new until
            // it recovers; what is already accepted finishes.
            if rt::overload::level() < rt::overload::Level::Overload
                && let Some(s) = Slot::take(w)
            {
                return Some(s);
            }
            rt::sleep(Duration::from_millis(10)).await;
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.svc.live.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        self.0.live.set(self.0.live.get() - 1);
        LIVE.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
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
