//! What the library tells of a connection, for `show quic`. Nothing is kept here: each call asks
//! the state machine.

use std::time::Duration;

/// The figures of one connection and of its way to the peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Figures {
    /// The handshake is not complete yet.
    pub handshaking: bool,
    /// It is closed or draining: nothing more is sent or taken.
    pub closed: bool,
    pub rtt: Duration,
    pub min_rtt: Duration,
    pub cwnd: u64,
    pub mtu: u16,
    pub sent_packets: u64,
    pub lost_packets: u64,
    pub lost_bytes: u64,
    pub congestion_events: u64,
}
