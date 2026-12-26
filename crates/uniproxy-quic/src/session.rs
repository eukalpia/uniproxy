//! A handshake that waits for its certificate.
//!
//! The resolver of rustls has to give a certificate at once, or the handshake has failed. When it says that the certificate
//! is on its way ([`Settings::late`](crate::Settings::late)), the ClientHello is kept, and a new session reads it as soon
//! as the certificate is there. It takes a packet of the client to look for it. One that hears nothing more sends a probe
//! again and again (RFC 9002, 6.2.2.1), but not every client does so when it has sent early data, and the pauses get
//! longer: so it is asked for a sign of life meanwhile (`endpoint::handshake`). The time for the whole handshake is
//! limited as that of any other.

use std::any::Any;
use std::sync::Arc;

use quinn_proto::crypto::rustls::QuicServerConfig;
use quinn_proto::crypto::{ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey, ServerConfig, Session, UnsupportedVersion};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{ConnectionId, Side, TransportError};

/// Whether the certificate is there, or will not come.
pub type IsOver = Box<dyn Fn() -> bool + Send + Sync>;

/// What the resolver has said on this thread since the last call: `Some`, if a certificate is on its way.
pub type TakeLate = fn() -> Option<IsOver>;

/// No ClientHello is longer: rustls refuses one that is.
const LONGEST_HELLO: usize = 64 * 1024;

/// The configuration of a listener whose certificates may be late.
pub(crate) struct Patient {
    pub inner: Arc<QuicServerConfig>,
    pub late: TakeLate,
}

impl ServerConfig for Patient {
    fn initial_keys(&self, version: u32, dst_cid: &ConnectionId) -> Result<Keys, UnsupportedVersion> {
        self.inner.initial_keys(version, dst_cid)
    }

    fn retry_tag(&self, version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        self.inner.retry_tag(version, orig_dst_cid, packet)
    }

    fn start_session(self: Arc<Self>, version: u32, params: &TransportParameters) -> Box<dyn Session> {
        let session = self.inner.clone().start_session(version, params);
        Box::new(PatientSession { config: self, version, params: *params, session, hello: Some(Vec::new()), waits: None })
    }
}

struct PatientSession {
    config: Arc<Patient>,
    version: u32,
    params: TransportParameters,
    session: Box<dyn Session>,
    /// What the client has said so far, as long as another session may have to read it.
    hello: Option<Vec<u8>>,
    /// The certificate that is waited for.
    waits: Option<IsOver>,
}

impl PatientSession {
    fn again(&mut self) {
        self.session = self.config.inner.clone().start_session(self.version, &self.params);
    }
}

impl Session for PatientSession {
    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        if self.waits.is_some() {
            // (The ClientHello was whole, and a client has nothing more to say before it hears something.)
            return Ok(false);
        }
        self.hello = self.hello.take().filter(|hello| hello.len() + buf.len() <= LONGEST_HELLO);
        if let Some(hello) = &mut self.hello {
            hello.extend_from_slice(buf);
        }
        // (What another handshake of this thread has left.)
        drop((self.config.late)());
        let read = self.session.read_handshake(buf);
        if read.is_err()
            && self.hello.is_some()
            && let Some(late) = (self.config.late)()
        {
            self.waits = Some(late);
            self.again();
            return Ok(false);
        }
        read
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        if let Some(is_over) = &self.waits {
            if !is_over() {
                return None;
            }
            self.waits = None;
            let hello = self.hello.take().unwrap_or_default();
            // If it has not come, there is nothing to say to the client: its time runs out.
            self.session.read_handshake(&hello).ok()?;
        }
        let keys = self.session.write_handshake(buf);
        if keys.is_some() {
            self.hello = None;
        }
        keys
    }

    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        self.session.initial_keys(dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.session.handshake_data()
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.session.peer_identity()
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        self.session.early_crypto()
    }

    fn early_data_accepted(&self) -> Option<bool> {
        self.session.early_data_accepted()
    }

    fn is_handshaking(&self) -> bool {
        self.session.is_handshaking()
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        self.session.transport_parameters()
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        self.session.next_1rtt_keys()
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        self.session.is_valid_retry(orig_dst_cid, header, payload)
    }

    fn export_keying_material(&self, output: &mut [u8], label: &[u8], context: &[u8]) -> Result<(), ExportKeyingMaterialError> {
        self.session.export_keying_material(output, label, context)
    }
}
