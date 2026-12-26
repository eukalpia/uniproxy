//! The connection that an HTTP check leaves open for the next one (`health.reuse`; HAProxy
//! `check-reuse-pool`, whose checks take a connection of the traffic: here that belongs to the threads
//! of the clients). A server may close it at any time, so that what goes wrong on it says nothing yet: the
//! check is made again on a new one.

use uniproxy_addr::Addr;

use super::connect::{Asked, ask};
use super::http_probe::Answer;
use super::{CheckParams, HttpProbe, h2_exchange, request};
use crate::lb::Server;
use crate::upstream::Upstream;

pub(super) struct Kept {
    pub conn: Upstream,
    /// It speaks HTTP/2.
    pub h2: Option<h2_exchange::Session>,
    pub tls: bool,
}

/// Whether the checks of `p` keep their connection. As in HAProxy, not if they go elsewhere or have several.
pub(super) fn keeps(p: &CheckParams) -> bool {
    p.reuse && p.links.is_empty() && !p.is_moved()
}

/// The answer on the connection of the check before this one. `None`: there is none, or it is of no use any
/// more, and is closed.
pub(super) async fn again(kept: &mut Option<Box<Kept>>, server: &Server, h: &HttpProbe, built: &request::Built) -> Option<Answer> {
    let mut old = kept.take()?;
    // The server may have moved.
    if !std::iter::once(server.addr()).chain(server.others(server.addr())).any(|addr: Addr| addr == old.conn.addr) {
        return None;
    }
    let Asked { answer, stays } = ask(&old.conn, h, built, (old.tls, true), old.h2.take()).await.ok()?;
    if let Some(h2) = stays {
        old.h2 = h2;
        *kept = Some(old);
    }
    Some(answer)
}
