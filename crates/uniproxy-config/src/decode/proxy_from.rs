//! Whose PROXY protocol header a listener believes: `proxy_protocol` of an HTTP or HTTPS listener and
//! `accept_proxy` of a TCP listener.

use crate::error::Diags;
use crate::model::AcceptProxy;
use crate::syntax::{Kind, Node};

use super::global::decode_trusted_proxies;
use super::util::{fields, required};

/// `{from: [10.0.0.0/8, 192.0.2.7, unix]}`, or what `all` reads: everybody, or nobody.
pub(super) fn decode_accept_proxy(d: &mut Diags, node: &Node, all: impl FnOnce(&mut Diags, &Node) -> Option<bool>) -> Option<AcceptProxy> {
    if !matches!(node.kind, Kind::Map(_)) {
        return all(d, node).map(AcceptProxy::from);
    }
    let entries = fields(d, node, &["from"])?;
    let from = required(d, entries, node.pos, "from")?;
    let proxies = decode_trusted_proxies(d, from)?;
    if proxies.nets.is_empty() && !proxies.unix {
        d.err(from.pos, "список from пуст: никто не смог бы подключиться", None);
        return None;
    }
    Some(AcceptProxy::From(proxies))
}
