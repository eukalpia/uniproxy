//! What a listener for QUIC is told, and the library's configuration made of it.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use quinn_proto::congestion::{BbrConfig, CubicConfig, NewRenoConfig};
use quinn_proto::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn_proto::{ClientConfig, EndpointConfig, IdleTimeout, ServerConfig, TransportConfig, ValidationTokenConfig, VarInt};
use ring::{digest, hkdf, hmac};

use crate::cid::{Cids, Keeper};
use crate::generation::{Generation, Secret};
use crate::session::{Patient, TakeLate};
use crate::tokens::Used;

/// Decides how fast a connection sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Congestion {
    #[default]
    Cubic,
    NewReno,
    Bbr,
}

/// See the fields. The defaults suit a public web server.
#[derive(Debug, Clone)]
pub struct Settings {
    /// A connection on which nothing arrives for so long is over.
    pub idle_timeout: Duration,
    /// How long a client may take for its handshake.
    pub handshake_timeout: Duration,
    /// How long a client may wait after its handshake until it is let in ([`crate::Connection::patience`]).
    pub admission_timeout: Duration,
    /// Streams that go both ways (requests) a client may have open at once.
    pub streams: u32,
    /// Streams that go one way a client may have open at once. HTTP/3 needs three.
    pub one_way_streams: u32,
    /// Bytes that may arrive on one stream before we have read them.
    pub stream_window: u32,
    /// Bytes that may arrive on all streams of a connection before we have read them: the most
    /// that a client can make us keep.
    pub window: u32,
    /// Bytes of a connection that we keep because they are not sent, or not acknowledged.
    pub send_window: u32,
    pub congestion: Congestion,
    /// Many datagrams with one system call, where the system can do it.
    pub segmentation: bool,
    /// Whether a client may go on from another address.
    pub migration: bool,
    /// While as many handshakes of a thread are under way, a client has to show that its address
    /// is its own, which costs it a round trip (RFC 9000, section 8.1.2). 0: always.
    pub retry_from: usize,
    /// The same for so many on all threads of a listener together, whatever `retry_from` says. `None`: not counted.
    pub retry_from_total: Option<usize>,
    /// Bytes that all connections of a listener may keep because they are not sent, or not acknowledged. `None`: only
    /// `send_window` limits each of them.
    pub send_memory: Option<u64>,
    /// Handshakes of a thread that may be under way at once. More are not answered.
    pub handshakes: usize,
    /// How often in a second a listener tells one that it knows no connection of theirs (RFC 9000,
    /// section 10.3), on all of its threads together. `None`: 50 times on each.
    pub resets_per_second: Option<u32>,
    /// What several machines behind one address have in common.
    pub cluster: Option<ClusterSecret>,
    /// A client that comes back may be heard before its handshake is over (0-RTT, [`crate::Connection::is_early`]): one that
    /// has the session that the TLS configuration keeps, and shows with a token that its address is its own. The
    /// tokens live for so long. `None`: every client is waited for.
    pub early_data: Option<Duration>,
    /// The resolver of the TLS configuration may say that a certificate is on its way: the handshake waits for it.
    /// `None`: every certificate is there or is not.
    pub late: Option<TakeLate>,
}

/// The secret of a cluster (HAProxy `cluster-secret`): any of its machines takes the token that another
/// has given to a client, and can end a connection that another has had.
#[derive(Clone, PartialEq, Eq)]
pub struct ClusterSecret([u8; 32]);

impl ClusterSecret {
    pub fn of(text: &str) -> ClusterSecret {
        ClusterSecret(digest::digest(&digest::SHA256, text.as_bytes()).as_ref().try_into().expect("SHA-256 has 32 bytes"))
    }
}

impl std::fmt::Debug for ClusterSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClusterSecret")
    }
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            idle_timeout: Duration::from_secs(30),
            handshake_timeout: Duration::from_secs(10),
            admission_timeout: Duration::from_secs(10),
            streams: 100,
            one_way_streams: 8,
            stream_window: 512 * 1024,
            window: 1024 * 1024,
            send_window: 1024 * 1024,
            congestion: Congestion::Cubic,
            segmentation: true,
            migration: true,
            retry_from: 100,
            retry_from_total: None,
            send_memory: None,
            handshakes: 1000,
            resets_per_second: None,
            cluster: None,
            early_data: None,
            late: None,
        }
    }
}

/// The keys of a listener: the same on all of its threads, and in the processes after it.
pub(crate) struct Keys {
    root: hmac::Key,
}

impl Keys {
    pub fn new(secret: &Secret) -> Keys {
        Keys { root: hmac::Key::new(hmac::HMAC_SHA256, secret) }
    }

    fn derive(&self, purpose: &str) -> [u8; 32] {
        hmac::sign(&self.root, purpose.as_bytes()).as_ref().try_into().expect("SHA-256 has 32 bytes")
    }

    pub fn identifiers(&self) -> [u8; 16] {
        self.derive("connection identifiers")[..16].try_into().expect("16 of 32 bytes")
    }
}

/// Why a TLS configuration is not for QUIC (RFC 9001, section 5.2).
const NO_INITIAL: &str = "TLS 1.3 with TLS_AES_128_GCM_SHA256 is needed";

fn invalid(what: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, format!("QUIC: {what}"))
}

impl Settings {
    /// A key that clients carry from one machine to another: of the cluster, if there is one.
    fn derive(&self, keys: &Keys, purpose: &str) -> [u8; 32] {
        match &self.cluster {
            Some(ClusterSecret(secret)) => Keys::new(secret).derive(purpose),
            None => keys.derive(purpose),
        }
    }

    /// Whether a listener can be made of this and `tls`.
    pub fn check(&self, tls: Arc<rustls::ServerConfig>) -> io::Result<()> {
        self.server(tls, &Keys::new(Generation::only().secret())).map(drop)
    }

    /// For new connections. `tls` must know TLS 1.3 and the protocols (ALPN) of the listener.
    pub(crate) fn server(&self, tls: Arc<rustls::ServerConfig>, keys: &Keys) -> io::Result<Arc<ServerConfig>> {
        // (RFC 9001, section 4.6.1: with QUIC it is all or nothing. The windows are the limit.)
        let early = if self.early_data.is_some() { u32::MAX } else { 0 };
        let mut tls = tls;
        if tls.max_early_data_size != early {
            Arc::make_mut(&mut tls).max_early_data_size = early;
        }
        let tls = QuicServerConfig::try_from(tls).map_err(|_| invalid(NO_INITIAL))?;
        let tokens = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]).extract(&self.derive(keys, "tokens"));
        let tls: Arc<dyn quinn_proto::crypto::ServerConfig> = match self.late {
            Some(late) => Arc::new(Patient { inner: Arc::new(tls), late }),
            None => Arc::new(tls),
        };
        let mut config = ServerConfig::new(tls, Arc::new(tokens));
        config.transport_config(Arc::new(self.transport()?)).migration(self.migration);
        if let Some(lifetime) = self.early_data {
            let mut tokens = ValidationTokenConfig::default();
            tokens.lifetime(lifetime).sent(2).log(Arc::new(Used::default()));
            config.validation_token_config(tokens);
        }
        // Every attempt is decided as it comes, so nothing waits for a decision.
        config.max_incoming(1).incoming_buffer_size(0).incoming_buffer_size_total(0);
        Ok(Arc::new(config))
    }

    /// For connections that we open.
    pub(crate) fn client(&self, tls: Arc<rustls::ClientConfig>) -> io::Result<ClientConfig> {
        let tls = QuicClientConfig::try_from(tls).map_err(|_| invalid(NO_INITIAL))?;
        let mut config = ClientConfig::new(Arc::new(tls));
        config.transport_config(Arc::new(self.transport()?));
        Ok(config)
    }

    fn transport(&self) -> io::Result<TransportConfig> {
        let idle = IdleTimeout::try_from(self.idle_timeout).map_err(|_| invalid("the idle timeout is too long"))?;
        let mut t = TransportConfig::default();
        t.max_idle_timeout(Some(idle))
            .max_concurrent_bidi_streams(self.streams.into())
            .max_concurrent_uni_streams(self.one_way_streams.into())
            .stream_receive_window(self.stream_window.min(self.window).into())
            .receive_window(VarInt::from_u32(self.window))
            .send_window(self.send_window.into())
            .datagram_receive_buffer_size(None)
            .enable_segmentation_offload(self.segmentation);
        match self.congestion {
            Congestion::Cubic => t.congestion_controller_factory(Arc::new(CubicConfig::default())),
            Congestion::NewReno => t.congestion_controller_factory(Arc::new(NewRenoConfig::default())),
            Congestion::Bbr => t.congestion_controller_factory(Arc::new(BbrConfig::default())),
        };
        Ok(t)
    }

    /// For the endpoint of one thread, of `threads`.
    pub(crate) fn endpoint(&self, keys: &Keys, cids: &Cids, keeper: Keeper, threads: usize) -> Arc<EndpointConfig> {
        let reset = hmac::Key::new(hmac::HMAC_SHA256, &self.derive(keys, "stateless reset"));
        let mut config = EndpointConfig::new(Arc::new(reset));
        config.cid_generator(cids.of(keeper));
        if let Some(n) = self.resets_per_second {
            // Each thread has the same share.
            config.min_reset_interval(Duration::from_secs(threads as u64) / n.max(1));
        }
        Arc::new(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn machines_with_one_secret_take_the_tokens_of_each_other() {
        let of = |secret: Option<&str>, machine: u8| {
            let settings = Settings { cluster: secret.map(ClusterSecret::of), ..Settings::default() };
            let keys = Keys::new(&[machine; 32]);
            (settings.derive(&keys, "tokens"), settings.derive(&keys, "stateless reset"), keys.identifiers())
        };
        let (one, other) = (of(Some("a secret"), 1), of(Some("a secret"), 2));
        assert_eq!((one.0, one.1), (other.0, other.1));
        assert_ne!(one.0, one.1, "each purpose has its own key");
        assert_ne!(one.2, other.2, "the connections stay those of the machine");
        assert_ne!(of(Some("another"), 1).0, one.0);
        assert_ne!(of(None, 1).0, of(None, 2).0);
    }
}
