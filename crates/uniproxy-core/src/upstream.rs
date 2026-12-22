//! Connections to backend servers: plain TCP, or TLS on top of it (HAProxy `server ... ssl`).

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use uniproxy_buf::Buf;
use uniproxy_rt::StreamOpts;
use uniproxy_rt::{self as rt, AsyncStream, TcpStream};
use uniproxy_tls::{ClientConfig, ServerName, TlsClientStream};

/// TLS settings of one server: the client config (trust roots, ALPN) and the name to send
/// as SNI and to verify the certificate against.
#[derive(Clone)]
pub struct ServerTls {
    pub config: Arc<ClientConfig>,
    pub name: ServerName<'static>,
}

impl std::fmt::Debug for ServerTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ServerTls({:?})", self.name)
    }
}

/// A connection to a backend server.
pub enum Upstream {
    Plain(TcpStream),
    Tls(Box<TlsClientStream>),
}

impl Upstream {
    /// The TCP socket underneath.
    pub fn tcp(&self) -> &TcpStream {
        match self {
            Upstream::Plain(s) => s,
            Upstream::Tls(s) => s.tcp(),
        }
    }
}

impl AsyncStream for Upstream {
    async fn recv(&self, buf: Buf) -> (io::Result<usize>, Buf) {
        match self {
            Upstream::Plain(s) => s.recv(buf).await,
            Upstream::Tls(s) => s.recv(buf).await,
        }
    }
    async fn send_all(&self, buf: Buf) -> (io::Result<()>, Buf) {
        match self {
            Upstream::Plain(s) => s.send_all(buf).await,
            Upstream::Tls(s) => s.send_all(buf).await,
        }
    }
    async fn shutdown_write(&self) -> io::Result<()> {
        match self {
            Upstream::Plain(s) => AsyncStream::shutdown_write(s).await,
            Upstream::Tls(s) => s.shutdown_write().await,
        }
    }
}

/// Connects to `addr` and, with `tls`, completes the TLS handshake — all within `limit`.
pub async fn connect(addr: SocketAddr, tls: Option<&ServerTls>, limit: Duration) -> io::Result<Upstream> {
    connect_with(addr, tls, limit, &StreamOpts::default()).await
}

/// Like [`connect`], with the socket options `opts` (keep-alive, linger, `source`, TFO).
pub async fn connect_with(
    addr: SocketAddr,
    tls: Option<&ServerTls>,
    limit: Duration,
    opts: &StreamOpts,
) -> io::Result<Upstream> {
    let fut = async {
        let tcp = TcpStream::connect_with(addr, opts).await?;
        match tls {
            None => Ok(Upstream::Plain(tcp)),
            Some(t) => {
                let s = TlsClientStream::connect(tcp, t.name.clone(), t.config.clone()).await?;
                Ok(Upstream::Tls(Box::new(s)))
            }
        }
    };
    match rt::timeout(limit, fut).await {
        Ok(r) => r,
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, format!("connect to {addr}: timeout after {limit:?}"))),
    }
}

/// Builds [`ServerTls`] for configured backends, sharing one client config per distinct
/// (verify, CA file) pair.
pub struct TlsBuilder {
    base_dir: Option<std::path::PathBuf>,
    configs: std::collections::HashMap<(bool, Option<std::path::PathBuf>, bool), Arc<ClientConfig>>,
}

impl TlsBuilder {
    /// `base_dir`: relative `ca` paths are resolved against it (the config file's directory).
    pub fn new(base_dir: Option<std::path::PathBuf>) -> TlsBuilder {
        TlsBuilder { base_dir, configs: std::collections::HashMap::new() }
    }

    /// TLS settings for backend `b` resolved to `addr`, or `None` for a plain backend.
    pub fn server(
        &mut self,
        b: &uniproxy_config::model::Backend,
        opts: &uniproxy_config::model::BackendTls,
        addr: SocketAddr,
    ) -> Result<Option<ServerTls>, String> {
        if !b.tls {
            return Ok(None);
        }
        let ca = opts.ca.as_ref().map(|p| match (&self.base_dir, p.is_relative()) {
            (Some(base), true) => base.join(p),
            _ => p.clone(),
        });
        let key = (opts.verify, ca.clone(), b.http2);
        let config = match self.configs.get(&key) {
            Some(c) => c.clone(),
            None => {
                use uniproxy_tls::RootsChoice;
                let roots = match (opts.verify, &ca) {
                    (false, _) => RootsChoice::DangerousInsecureSkipVerifyForTestBackends,
                    (true, Some(path)) => RootsChoice::CustomCaPem(
                        std::fs::read(path).map_err(|e| format!("backend_tls.ca {}: {e}", path.display()))?,
                    ),
                    (true, None) => RootsChoice::WebPki,
                };
                let alpn: &[&[u8]] = if b.http2 { &[b"h2", b"http/1.1"] } else { &[b"http/1.1"] };
                let c = uniproxy_tls::client_config(roots, alpn)
                    .map_err(|e| format!("backend_tls: {e}"))?;
                self.configs.insert(key, c.clone());
                c
            }
        };
        // SNI and the name checked against the certificate: explicit, else the host name of
        // the address, else the IP (certificates can carry IP SANs).
        let name = match (&opts.sni, &b.addr) {
            (Some(n), _) => ServerName::try_from(n.clone()).map_err(|e| format!("backend_tls.sni {n}: {e}"))?,
            (None, uniproxy_config::model::Address::Name { host, .. }) => {
                ServerName::try_from(host.clone()).map_err(|e| format!("backend {host}: {e}"))?
            }
            (None, _) => ServerName::IpAddress(addr.ip().into()),
        };
        Ok(Some(ServerTls { config, name }))
    }
}
