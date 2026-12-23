//! Connections to backend servers: plain TCP, or TLS on top of it (HAProxy `server ... ssl`).

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_buf::Buf;
use uniproxy_config::model::BackendTls;
use uniproxy_rt::StreamOpts;
use uniproxy_rt::{self as rt, AsyncStream, TcpStream};
use uniproxy_tls::{ClientConfig, ServerName, TlsClientStream};

use crate::lb::Server;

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

/// A connection to a server.
pub struct Upstream {
    /// The address it was made to. The server's own may have changed since.
    pub addr: SocketAddr,
    link: Transport,
}

enum Transport {
    Plain(TcpStream),
    Tls(Box<TlsClientStream>),
}

impl Upstream {
    /// The TCP socket underneath.
    pub fn tcp(&self) -> &TcpStream {
        match &self.link {
            Transport::Plain(s) => s,
            Transport::Tls(s) => s.tcp(),
        }
    }

    /// The TLS session; `None` in the clear.
    pub fn tls(&self) -> Option<&TlsClientStream> {
        match &self.link {
            Transport::Plain(_) => None,
            Transport::Tls(s) => Some(s),
        }
    }
}

impl AsyncStream for Upstream {
    async fn recv(&self, buf: Buf) -> (io::Result<usize>, Buf) {
        match &self.link {
            Transport::Plain(s) => s.recv(buf).await,
            Transport::Tls(s) => s.recv(buf).await,
        }
    }
    async fn send_all(&self, buf: Buf) -> (io::Result<()>, Buf) {
        match &self.link {
            Transport::Plain(s) => s.send_all(buf).await,
            Transport::Tls(s) => s.send_all(buf).await,
        }
    }
    async fn shutdown_write(&self) -> io::Result<()> {
        match &self.link {
            Transport::Plain(s) => AsyncStream::shutdown_write(s).await,
            Transport::Tls(s) => s.shutdown_write().await,
        }
    }
}

/// Connects to `server` within `limit`, TLS handshake included.
pub async fn connect(server: &Server, limit: Duration) -> io::Result<Upstream> {
    connect_with(server, server.tls.as_ref(), limit, &StreamOpts::default()).await
}

/// Like [`connect`], with these TLS settings instead of the server's, and the socket options
/// `opts` (keep-alive, linger, `source`, TFO).
///
/// A name with several addresses is tried address by address, beginning with the one that
/// answered last: `localhost` is `::1` first on many systems, and the server listens on
/// `127.0.0.1` only. Each gets an equal share of the time that is left.
pub async fn connect_with(
    server: &Server,
    tls: Option<&ServerTls>,
    limit: Duration,
    opts: &StreamOpts,
) -> io::Result<Upstream> {
    if !server.is_placed() {
        server.lost();
        return Err(io::Error::new(io::ErrorKind::NotFound, "its name has no address"));
    }
    let by = Instant::now() + limit;
    let first = server.addr();
    let others = server.others(first);
    let mut left = 1 + others.len() as u32;
    let several = left > 1;
    let mut failed: Option<io::Error> = None;
    for addr in std::iter::once(first).chain(others) {
        let share = by.saturating_duration_since(Instant::now()) / left;
        left -= 1;
        match rt::timeout(share, connect_to(addr, tls, opts)).await.unwrap_or_else(|_| Err(late(share))) {
            Ok(link) => {
                server.answered(addr);
                return Ok(Upstream { addr, link });
            }
            Err(e) if several => {
                let before = failed.map(|f| format!("{f}; ")).unwrap_or_default();
                failed = Some(io::Error::new(e.kind(), format!("{before}{addr}: {e}")));
            }
            Err(e) => failed = Some(e),
        }
    }
    Err(failed.unwrap_or_else(|| late(limit)))
}

fn late(limit: Duration) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, format!("no answer within {limit:.1?}"))
}

async fn connect_to(addr: SocketAddr, tls: Option<&ServerTls>, opts: &StreamOpts) -> io::Result<Transport> {
    let tcp = TcpStream::connect_with(addr, opts).await?;
    match tls {
        None => Ok(Transport::Plain(tcp)),
        Some(t) => {
            let s = TlsClientStream::connect(tcp, t.name.clone(), t.config.clone()).await?;
            Ok(Transport::Tls(Box::new(s)))
        }
    }
}

/// Builds [`ServerTls`] for configured backends, sharing one client config per distinct
/// `backend_tls` (and `http2`). Files named there are read here, so a reload reads them again.
pub struct TlsBuilder {
    base_dir: Option<std::path::PathBuf>,
    configs: std::collections::HashMap<(BackendTls, bool), Arc<ClientConfig>>,
}

impl TlsBuilder {
    /// `base_dir`: relative paths in `backend_tls` are resolved against it (the config file's directory).
    pub fn new(base_dir: Option<std::path::PathBuf>) -> TlsBuilder {
        TlsBuilder { base_dir, configs: std::collections::HashMap::new() }
    }

    /// Reads a file of `backend_tls`, resolving a relative path against the config directory.
    fn read(&self, p: &std::path::Path) -> Result<Vec<u8>, String> {
        let full = match (&self.base_dir, p.is_relative()) {
            (Some(base), true) => base.join(p),
            _ => p.to_path_buf(),
        };
        std::fs::read(&full).map_err(|e| format!("backend_tls {}: {e}", full.display()))
    }

    /// TLS settings for backend `b`, or `None` for a plain one.
    pub fn server(&mut self, b: &uniproxy_config::model::Backend, opts: &BackendTls) -> Result<Option<ServerTls>, String> {
        if !b.tls {
            return Ok(None);
        }
        let key = (opts.clone(), b.http2);
        let config = match self.configs.get(&key) {
            Some(c) => c.clone(),
            None => {
                use uniproxy_tls::RootsChoice;
                let roots = match (opts.verify, &opts.ca) {
                    (false, _) => RootsChoice::DangerousInsecureSkipVerifyForTestBackends,
                    (true, Some(path)) => RootsChoice::CustomCaPem(self.read(path)?),
                    (true, None) => RootsChoice::WebPki,
                };
                let identity = match (&opts.cert, &opts.key) {
                    (Some(c), Some(k)) => Some((self.read(c)?, self.read(k)?)),
                    _ => None,
                };
                let crl_pem = match &opts.crl {
                    Some(p) => Some(self.read(p)?),
                    None => None,
                };
                let verify_host = match &opts.verify_host {
                    Some(n) => Some(ServerName::try_from(n.clone()).map_err(|e| format!("backend_tls.verify_host {n}: {e}"))?),
                    None => None,
                };
                let alpn: Vec<Vec<u8>> =
                    if b.http2 { vec![b"h2".to_vec(), b"http/1.1".to_vec()] } else { vec![b"http/1.1".to_vec()] };
                let params = uniproxy_tls::TlsParams {
                    min: opts.min_version,
                    max: opts.max_version,
                    cipher_suites: opts.cipher_suites.clone(),
                    curves: opts.curves.clone(),
                    tickets: true,
                };
                let c = uniproxy_tls::client_config_with(uniproxy_tls::ClientOptions {
                    roots,
                    alpn,
                    params,
                    identity,
                    crl_pem,
                    verify_host,
                })
                .map_err(|e| format!("backend_tls: {e}"))?;
                self.configs.insert(key, c.clone());
                c
            }
        };
        // SNI and the name checked against the certificate: explicit, else the host name of
        // the address, else the IP (certificates can carry IP SANs).
        let name = match (&opts.sni, &b.addr) {
            (Some(n), _) => ServerName::try_from(n.clone()).map_err(|e| format!("backend_tls.sni {n}: {e}"))?,
            (None, _) if matches!(b.replicas, uniproxy_config::model::Replicas::Records(_)) => {
                return Err(format!("the servers of an SRV name need backend_tls.sni: the name in their certificate ({:?})", b.addr));
            }
            (None, uniproxy_config::model::Address::Name { host, .. }) => {
                ServerName::try_from(host.clone()).map_err(|e| format!("backend {host}: {e}"))?
            }
            (None, uniproxy_config::model::Address::Ip(addr)) => ServerName::IpAddress(addr.ip().into()),
            (None, _) => return Err("a server with TLS and no host name needs backend_tls.sni".into()),
        };
        Ok(Some(ServerTls { config, name }))
    }
}
