//! `show quic`: which QUIC connections the threads are asked for. The rows are those of
//! `show sess`, each with its figures.

use uniproxy_api::{QuicFilter, QuicQuery, SessionRows};
use uniproxy_core::sessions::{QuicWhich, Which};

use super::Api;
use super::sess::collect;

pub(super) async fn list(api: &Api<'_>, query: &QuicQuery, most: usize) -> SessionRows {
    let which = match query.filter {
        // There is no QUIC to the servers: nothing is asked of the threads.
        QuicFilter::Backend => return SessionRows::default(),
        QuicFilter::Default => Which { quic: Some(QuicWhich::Open), ..Which::default() },
        QuicFilter::All => Which { quic: Some(QuicWhich::All), ..Which::default() },
        QuicFilter::Closing => Which { quic: Some(QuicWhich::Closing), ..Which::default() },
        QuicFilter::Id(id) => Which { id: Some(id), quic: Some(QuicWhich::All), ..Which::default() },
    };
    collect(api, which, most).await
}
