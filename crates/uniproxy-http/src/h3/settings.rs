//! What we advertise to HTTP/3 clients and how much of it they may use.

use std::time::Duration;

use uniproxy_config::model::{Congestion, Limits};
use uniproxy_h3::{AbuseLimits, Settings};
use uniproxy_quic as quic;

/// HTTP/3 to clients.
#[derive(Debug, Clone)]
pub struct Http3 {
    pub http: Settings,
    /// A connection on which nothing arrives for so long is over, whatever is under way on it:
    /// that of the QUIC listener.
    pub idle_timeout: Duration,
    /// Bytes of all the requests of a connection that nobody has taken yet, at most.
    pub untaken: usize,
}

/// What the QUIC listener is told.
pub fn transport(limits: &Limits) -> quic::Settings {
    let c = &limits.http3;
    quic::Settings {
        idle_timeout: c.idle_timeout,
        handshake_timeout: limits.handshake_timeout.unwrap_or(limits.header_timeout),
        streams: c.max_streams,
        stream_window: c.stream_window,
        window: c.connection_window,
        send_window: c.send_window,
        congestion: match c.congestion {
            Congestion::Cubic => quic::Congestion::Cubic,
            Congestion::NewReno => quic::Congestion::NewReno,
            Congestion::Bbr => quic::Congestion::Bbr,
        },
        segmentation: c.segmentation,
        migration: c.migration,
        retry_from: c.retry_from as usize,
        retry_from_total: c.retry_from_total.map(|n| n as usize),
        send_memory: c.send_memory,
        handshakes: c.max_handshakes as usize,
        resets_per_second: c.stateless_resets_per_second,
        ..quic::Settings::default()
    }
}

impl Http3 {
    pub(crate) fn of(limits: &Limits) -> Http3 {
        let c = &limits.http3;
        let http = Settings {
            max_request_streams: c.max_streams,
            max_total_streams: c.max_total_streams,
            max_field_count: limits.max_header_fields as usize,
            connect_protocol: c.websocket,
            abuse: AbuseLimits {
                peer_resets_per_window: c.max_resets_per_second,
                glitches_threshold: c.glitches_threshold,
                ..AbuseLimits::default()
            },
            ..Settings::default()
        };
        Http3 { http, idle_timeout: c.idle_timeout, untaken: c.connection_window as usize }
    }

    /// How often a silent client is asked for a sign of life while it waits for an answer.
    pub(crate) fn ping_every(&self) -> Duration {
        (self.idle_timeout / 3).min(Duration::from_secs(10))
    }
}

impl Default for Http3 {
    fn default() -> Http3 {
        Http3 { http: Settings { connect_protocol: true, ..Settings::default() }, idle_timeout: Duration::from_secs(30), untaken: 1 << 20 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_all_connections_share_reaches_the_listener() {
        let usual = transport(&Limits::default());
        assert_eq!((usual.retry_from, usual.retry_from_total, usual.send_memory), (100, None, None));
        let http3 = uniproxy_config::model::Http3 { retry_from_total: Some(70), send_memory: Some(5 << 30), ..Default::default() };
        let told = transport(&Limits { http3, ..Limits::default() });
        assert_eq!((told.retry_from, told.retry_from_total, told.send_memory), (100, Some(70), Some(5 << 30)));
    }
}
