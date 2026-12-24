//! What `show quic` shows of a QUIC connection of a client: the figures that the library tells,
//! and the requests on it. Only the threads that own the connections make these.

use std::time::Duration;

use uniproxy_addr::Addr;

/// The figures of a QUIC connection, as its way to the client tells them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicState {
    /// The handshake is not complete yet.
    pub handshaking: bool,
    /// It is closed or draining.
    pub closed: bool,
    /// Our address that the client talks to.
    pub local: Addr,
    pub rtt: Duration,
    pub min_rtt: Duration,
    pub cwnd: u64,
    pub mtu: u16,
    pub sent_packets: u64,
    pub lost_packets: u64,
    pub lost_bytes: u64,
    pub congestion_events: u64,
}

/// A request that is being served on a QUIC connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenRequest {
    /// The number of its stream.
    pub stream: u64,
    /// Since when it is served, if that is known.
    pub age: Option<Duration>,
}

/// What is known of a QUIC connection beyond its figures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicView {
    pub state: QuicState,
    /// How often the client has gone against the protocol.
    pub glitches: u32,
    /// The requests on it, in the order of their streams.
    pub requests: Vec<OpenRequest>,
}

/// Which QUIC connections a listing takes: the open ones, the closing ones, or all of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicWhich {
    Open,
    Closing,
    All,
}

impl QuicWhich {
    pub(super) fn takes(self, state: &QuicState) -> bool {
        match self {
            QuicWhich::Open => !state.closed,
            QuicWhich::Closing => state.closed,
            QuicWhich::All => true,
        }
    }
}
