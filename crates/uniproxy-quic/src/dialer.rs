//! Connections that we open.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::rc::Rc;
use std::sync::Arc;

use quinn_proto::ClientConfig;
use uniproxy_io::sock::{self, ListenOpts};
use uniproxy_rt as rt;

use crate::connection::{Connection, Lost};
use crate::endpoint::{Inner, Shared, handshake};
use crate::generation::Generation;
use crate::settings::{Keys, Settings};

/// Opens connections from one UDP port of its own. It belongs to its thread. The connections stay
/// when it is dropped.
pub struct Dialer {
    inner: Rc<Inner>,
}

/// How the servers are talked to: see [`Dialer::tls`].
#[derive(Clone)]
pub struct Tls(ClientConfig);

impl Dialer {
    /// For servers with IPv4 addresses, or for those with IPv6 addresses. Inside of the runtime.
    pub fn new(ipv6: bool, settings: Settings) -> io::Result<Dialer> {
        let any: SocketAddr = match ipv6 {
            true => (Ipv6Addr::UNSPECIFIED, 0).into(),
            false => (Ipv4Addr::UNSPECIFIED, 0).into(),
        };
        let generation = Generation::only();
        let keys = Keys::new(generation.secret());
        let shared = Shared::new(sock::udp_open(any, 1, &ListenOpts::default())?, 1, &keys, settings, generation)?;
        Ok(Dialer { inner: Inner::start(Arc::new(shared), 0, None)? })
    }

    /// `config` must know TLS 1.3 and the protocols (ALPN) to be spoken.
    pub fn tls(&self, config: Arc<rustls::ClientConfig>) -> io::Result<Tls> {
        self.inner.shared.settings.client(config).map(Tls)
    }

    /// Connects to the server at `to`, whose certificate must be for `name`.
    pub async fn connect(&self, to: SocketAddr, name: &str, tls: &Tls) -> io::Result<Connection> {
        self.begin(to, name, tls, false).await
    }

    /// The same, but if there is a session with the server that allows it, the connection is there at once, and what is
    /// written on it goes with the first message ([`Connection::is_early`]). Whoever records it can repeat it.
    pub async fn connect_early(&self, to: SocketAddr, name: &str, tls: &Tls) -> io::Result<Connection> {
        self.begin(to, name, tls, true).await
    }

    async fn begin(&self, to: SocketAddr, name: &str, tls: &Tls, early: bool) -> io::Result<Connection> {
        let begun = self.inner.quic.borrow_mut().connect(rt::now(), tls.0.clone(), to, name);
        let (handle, quic) = begun.map_err(io::Error::other)?;
        let until = rt::now() + self.inner.shared.settings.handshake_timeout;
        handshake(self.inner.add(handle, quic), until, early).await.map_err(|lost| match lost {
            Lost::TimedOut => io::ErrorKind::TimedOut.into(),
            Lost::Failed(why) => io::Error::other(why),
            Lost::Closed(_) | Lost::ByUs => io::ErrorKind::ConnectionRefused.into(),
        })
    }
}

impl Drop for Dialer {
    fn drop(&mut self) {
        self.inner.close();
    }
}
