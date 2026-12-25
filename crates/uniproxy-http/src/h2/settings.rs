//! The engine settings that the configuration gives: `limits.http2` for the clients,
//! `limits.http2_upstream` for the servers.

use uniproxy_config::model::{Http2, Http2Upstream};
use uniproxy_h2conn::{AbuseLimits, Settings};

/// What we advertise to a client and how many violations it may make.
pub fn server(c: &Http2, max_header_fields: u32) -> Settings {
    Settings {
        max_concurrent_streams: c.max_streams,
        initial_window_size: c.initial_window,
        connection_window_size: c.connection_window,
        max_frame_size: c.max_frame_size,
        header_table_size: c.header_table_size,
        max_total_streams: c.max_total_streams,
        connect_protocol: c.websocket,
        max_header_fields: max_header_fields as usize,
        abuse: AbuseLimits {
            peer_resets_per_window: c.max_resets_per_second,
            glitches_threshold: c.glitches_threshold,
            ..AbuseLimits::default()
        },
        ..Settings::default()
    }
}

/// What we ask of a server. The defaults of [`Settings::client`] keep an overloaded server
/// from failing a whole connection with one bad stream.
pub fn client(c: &Http2Upstream, max_header_fields: u32) -> Settings {
    let base = Settings::client();
    Settings {
        max_concurrent_streams: c.max_streams,
        initial_window_size: c.initial_window,
        connection_window_size: c.connection_window,
        max_frame_size: c.max_frame_size,
        max_header_fields: max_header_fields as usize,
        abuse: AbuseLimits { glitches_threshold: c.glitches_threshold, ..base.abuse.clone() },
        ..base
    }
}
