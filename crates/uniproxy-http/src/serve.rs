//! Accepting clients: the listeners' accept loops, connection limits, the TLS configuration
//! per site, and the PROXY protocol header.

use std::rc::Rc;

use uniproxy_addr::Addr;
use uniproxy_buf::Buf;
use uniproxy_core::greeting::{ClientTls, Ends, Greeting, handshake_error, read_greeting};
use uniproxy_core::proxy_protocol::Tlvs;
use uniproxy_core::sessions::{Door, Session};
use uniproxy_rt::{self as rt, LocalAccept};

use crate::client_conn::{ClientConn, Speaks};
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
    let gate = worker.svc.gate(false);
    let door = Door::of(gate);
    while let Some(Ok((client, peer))) = accept.accept_until_shutdown().await {
        let place = gate.enter().await;
        let (since, session) = (rt::now(), Session::begin(&door, &client, peer));
        let w = worker.clone();
        rt::spawn(async move {
            let _place = place;
            let Some(Met { ends, announced, early }) = meet(&client, peer, proxy_protocol, false, &w).await else { return };
            session.is_of(ends.client);
            let conn = ClientConn { announced, ready: rt::now(), ..ClientConn::plain(ends, since, session) };
            serve_connection(client, early, conn, &w).await
        });
    }
}

/// Accept loop for one HTTPS listener: TLS handshake (bounded by the handshake timeout),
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
    let gate = worker.svc.gate(true);
    let door = Door::of(gate);
    while let Some(Ok((tcp, peer))) = accept.accept_until_shutdown().await {
        let place = gate.enter().await;
        let (since, session) = (rt::now(), Session::begin(&door, &tcp, peer));
        let (w, tls) = (worker.clone(), tls.clone());
        rt::spawn(async move {
            let _place = place;
            let Some(Met { ends, announced, early }) = meet(&tcp, peer, proxy_protocol, true, &w).await else { return };
            session.is_of(ends.client);
            let limit = w.svc.opts.handshake_timeout;
            let client = match uniproxy_tls::TlsStream::accept_with(tcp, early, |sni| tls.for_sni(sni), limit).await {
                Ok(client) => client,
                Err(e) => return w.lost(ends, true, handshake_error(&e)),
            };
            let h2 = client.alpn() == Some(b"h2");
            let conn = ClientConn {
                tls: Some(Rc::new(ClientTls::of(&client))),
                speaks: if h2 { Speaks::Http2 } else { Speaks::Http1 },
                announced,
                ready: rt::now(),
                ..ClientConn::plain(ends, since, session)
            };
            if h2 && w.svc.opts.h2_enabled {
                crate::h2::serve_h2(client, rt::small_buf_pool().get(), conn, w).await;
            } else {
                serve_connection(client, None, conn, &w).await;
            }
        });
    }
}

/// The TLS server configurations of the HTTPS listener: the default one, and one per site with
/// client authentication, chosen by SNI after the ClientHello.
pub struct TlsConfigs {
    default: uniproxy_tls::ListenerTls,
    /// Exact host names, lowercase.
    exact: std::collections::HashMap<String, uniproxy_tls::ListenerTls>,
    /// `*.suffix` hosts: (".suffix", configuration).
    wildcard: Vec<(String, uniproxy_tls::ListenerTls)>,
}

impl TlsConfigs {
    pub fn new(default: std::sync::Arc<rustls::ServerConfig>) -> TlsConfigs {
        TlsConfigs {
            default: uniproxy_tls::ListenerTls::Fixed(default),
            exact: Default::default(),
            wildcard: Vec::new(),
        }
    }

    /// Uses `cfg` for SNI `host` (`*.example.com` covers one label).
    pub fn add(&mut self, host: &str, cfg: std::sync::Arc<rustls::ServerConfig>) {
        self.put(host, uniproxy_tls::ListenerTls::Fixed(cfg));
    }

    /// Uses the configuration that a commit of CA or CRL files replaces, for SNI `host`.
    pub fn add_live(&mut self, host: &str, live: uniproxy_tls::LiveConfig) {
        self.put(host, uniproxy_tls::ListenerTls::Live(live));
    }

    fn put(&mut self, host: &str, tls: uniproxy_tls::ListenerTls) {
        match host.strip_prefix('*') {
            Some("") => self.default = tls,
            Some(suffix) => self.wildcard.push((suffix.to_ascii_lowercase(), tls)),
            None => {
                self.exact.insert(host.to_ascii_lowercase(), tls);
            }
        }
    }

    /// The configuration of a handshake that starts now, for the SNI it asked for.
    pub(crate) fn for_sni(&self, sni: Option<&str>) -> std::sync::Arc<rustls::ServerConfig> {
        let Some(name) = sni.map(str::to_ascii_lowercase) else { return self.default.get() };
        if let Some(c) = self.exact.get(&name) {
            return c.get();
        }
        for (suffix, c) in &self.wildcard {
            if let Some(label) = name.strip_suffix(suffix.as_str())
                && !label.is_empty()
                && !label.contains('.')
            {
                return c.get();
            }
        }
        self.default.get()
    }
}

/// A new connection, before its first own byte.
struct Met {
    ends: Ends,
    /// The fields of the PROXY header, if the client sends one.
    announced: Option<Tlvs>,
    /// What has already come after the header.
    early: Option<Buf>,
}

/// Who is at the ends of a new connection: those of the socket, or with `proxy_protocol` what the
/// PROXY header says that the client sent first (read within the head timeout). `None` closes the
/// connection.
async fn meet(client: &rt::TcpStream, peer: Addr, proxy_protocol: bool, tls: bool, w: &Rc<Worker>) -> Option<Met> {
    let ends = Ends { client: peer, local: client.bound_to() };
    if !proxy_protocol {
        return Some(Met { ends, announced: None, early: None });
    }
    match read_greeting(client, ends, w.svc.opts.head_timeout).await {
        Ok(Greeting { ends, tlvs, rest }) => Some(Met { ends, announced: Some(tlvs), early: rest }),
        Err(e) => {
            w.lost(ends, tls, e);
            None
        }
    }
}
