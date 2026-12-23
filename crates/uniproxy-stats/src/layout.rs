//! Slot layout: the offset of every counter of every object.
//!
//! In the block of a registry frontends come first, then backends. A server has a block of its
//! own (`tally.rs`). Backends and servers use the same per-object layout ([`be`]), so one code
//! path reads both.

/// Slot offsets of a frontend (relative to its base).
pub(crate) mod fe {
    /// Connections accepted (cumulative).
    pub(crate) const CONNECTIONS_TOTAL: usize = 0;
    /// Connections open now (gauge).
    pub(crate) const CONNECTIONS_CURRENT: usize = 1;
    /// Requests received (cumulative).
    pub(crate) const REQUESTS_TOTAL: usize = 2;
    /// Bytes received from clients.
    pub(crate) const BYTES_IN: usize = 3;
    /// Bytes sent to clients.
    pub(crate) const BYTES_OUT: usize = 4;
    /// Six HTTP response classes: 1xx, 2xx, 3xx, 4xx, 5xx, other.
    pub(crate) const RESPONSES: usize = 5;
    /// Requests refused by a rule (rate limit, deny).
    pub(crate) const DENIED: usize = 11;
    /// Malformed or failed requests (HAProxy `ereq`).
    pub(crate) const ERRORS: usize = 12;
    /// Connection-rate window.
    pub(crate) const CONN_RATE: usize = 13;
    /// Request-rate window.
    pub(crate) const REQ_RATE: usize = CONN_RATE + crate::rate::SLOTS;
    /// Most connections open at once, per thread (gauge maximum). The snapshot sums them.
    pub(crate) const CONNECTIONS_MAX: usize = REQ_RATE + crate::rate::SLOTS;
    /// Slots per frontend.
    pub(crate) const SLOTS: usize = CONNECTIONS_MAX + 1;
}

/// Slot offsets of a backend or a server (relative to its base).
pub(crate) mod be {
    use crate::hist;

    /// Sessions opened (cumulative).
    pub(crate) const SESSIONS_TOTAL: usize = 0;
    /// Sessions open now (gauge).
    pub(crate) const SESSIONS_CURRENT: usize = 1;
    /// Requests forwarded (cumulative).
    pub(crate) const REQUESTS_TOTAL: usize = 2;
    /// Request bytes received from clients.
    pub(crate) const BYTES_IN: usize = 3;
    /// Response bytes sent to clients.
    pub(crate) const BYTES_OUT: usize = 4;
    /// Six HTTP response classes: 1xx, 2xx, 3xx, 4xx, 5xx, other.
    pub(crate) const RESPONSES: usize = 5;
    /// Failed connection attempts (HAProxy `econ`).
    pub(crate) const CONNECT_ERRORS: usize = 11;
    /// Failed responses (HAProxy `eresp`).
    pub(crate) const RESPONSE_ERRORS: usize = 12;
    /// Retried connections (HAProxy `wretr`).
    pub(crate) const RETRIES: usize = 13;
    /// Request-rate window.
    pub(crate) const REQ_RATE: usize = 14;
    /// Connect-time histogram.
    pub(crate) const CONNECT_HIST: usize = REQ_RATE + crate::rate::SLOTS;
    /// Time-to-first-byte histogram.
    pub(crate) const RESPONSE_HIST: usize = CONNECT_HIST + hist::SLOTS;
    /// Total-time histogram.
    pub(crate) const TOTAL_HIST: usize = RESPONSE_HIST + hist::SLOTS;
    /// Most sessions open at once, per thread (gauge maximum). The snapshot sums them.
    pub(crate) const SESSIONS_MAX: usize = TOTAL_HIST + hist::SLOTS;
    /// Requests and connections that the client gave up (HAProxy `cli_abrt`),
    pub(crate) const CLIENT_ABORTS: usize = SESSIONS_MAX + 1;
    /// and those that the server broke off (HAProxy `srv_abrt`).
    pub(crate) const SERVER_ABORTS: usize = CLIENT_ABORTS + 1;
    /// Slots per backend or server.
    pub(crate) const SLOTS: usize = SERVER_ABORTS + 1;
}

// Compile-time check that the slot regions are ordered and do not overlap.
const _: () = {
    assert!(fe::CONNECTIONS_TOTAL < fe::CONNECTIONS_CURRENT);
    assert!(fe::RESPONSES + 6 == fe::DENIED);
    assert!(fe::CONN_RATE + crate::rate::SLOTS == fe::REQ_RATE);
    assert!(be::RETRIES + 1 == be::REQ_RATE);
    assert!(be::RESPONSES + 6 == be::CONNECT_ERRORS);
    assert!(be::REQ_RATE + crate::rate::SLOTS == be::CONNECT_HIST);
};

/// Object counts, from which every base offset follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Layout {
    pub(crate) frontends: usize,
    pub(crate) backends: usize,
}

impl Layout {
    /// All slots of one thread.
    pub(crate) fn slots(self) -> usize {
        self.frontends * fe::SLOTS + self.backends * be::SLOTS
    }

    /// Base offset of frontend `i`.
    pub(crate) fn frontend_base(self, i: usize) -> usize {
        i * fe::SLOTS
    }

    /// Base offset of backend `i`.
    pub(crate) fn backend_base(self, i: usize) -> usize {
        self.frontends * fe::SLOTS + i * be::SLOTS
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hist;

    #[test]
    fn regions_do_not_overlap() {
        assert_eq!(fe::RESPONSES + 6, fe::DENIED);
        assert_eq!(fe::CONN_RATE + crate::rate::SLOTS, fe::REQ_RATE);
        assert_eq!(fe::REQ_RATE + crate::rate::SLOTS, fe::CONNECTIONS_MAX);
        assert_eq!(fe::CONNECTIONS_MAX + 1, fe::SLOTS);
        assert_eq!(be::RESPONSES + 6, be::CONNECT_ERRORS);
        assert_eq!(be::REQ_RATE + crate::rate::SLOTS, be::CONNECT_HIST);
        assert_eq!(be::TOTAL_HIST + hist::SLOTS, be::SESSIONS_MAX);
        assert_eq!((be::SESSIONS_MAX + 1, be::SERVER_ABORTS + 1), (be::CLIENT_ABORTS, be::SLOTS));
    }

    #[test]
    fn bases_are_contiguous() {
        let l = Layout {
            frontends: 2,
            backends: 3,
        };
        assert_eq!(l.frontend_base(1), fe::SLOTS);
        assert_eq!(l.backend_base(0), 2 * fe::SLOTS);
        assert_eq!(l.backend_base(2) + be::SLOTS, l.slots());
    }
}
