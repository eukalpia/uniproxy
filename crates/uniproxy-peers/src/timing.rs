//! Protocol timers, in milliseconds, with the values peers.c uses.
//!
//! The session does not sleep. The host calls `on_tick(now)` and compares against these.

/// Startup resync wait for a teacher or for a remote peer (`PEER_RESYNC_TIMEOUT`).
pub const RESYNC_TIMEOUT_MS: u64 = 5_000;
/// Silence after which a peer session is dead (`PEER_RECONNECT_TIMEOUT`).
pub const PEER_RECONNECT_TIMEOUT_MS: u64 = 5_000;
/// Reconnect delay to an old local process (`PEER_LOCAL_RECONNECT_TIMEOUT`).
pub const LOCAL_RECONNECT_TIMEOUT_MS: u64 = 500;
/// Idle interval before a heartbeat is sent (`PEER_HEARTBEAT_TIMEOUT`).
pub const HEARTBEAT_INTERVAL_MS: u64 = 3_000;
/// Base of the random reconnect delay after a dropped session (`50 + ha_random() % 2000`).
pub const RECONNECT_BASE_MS: u64 = 50;
/// Range of the random reconnect delay.
pub const RECONNECT_JITTER_MS: u64 = 2_000;
/// Time allowed for the handshake to complete. HAProxy uses the reconnect timeout here.
pub const HANDSHAKE_TIMEOUT_MS: u64 = 5_000;

/// Reconnect delay for a given random value: `RECONNECT_BASE_MS + random % RECONNECT_JITTER_MS`.
pub fn reconnect_delay_ms(random: u32) -> u64 {
    RECONNECT_BASE_MS + u64::from(random) % RECONNECT_JITTER_MS
}
