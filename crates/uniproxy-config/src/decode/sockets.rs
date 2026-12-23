//! `limits.sockets: { client: {rcvbuf, sndbuf, notsent_lowat}, server: {...} }`.

use crate::error::Diags;
use crate::model::*;
use crate::syntax::{Entry, Node};
use crate::value;

use super::util::{fields, get, typed};

const SIDE_KEYS: &[&str] = &["rcvbuf", "sndbuf", "notsent_lowat"];
const SOCKETS_KEYS: &[&str] = &["client", "server"];

pub(super) fn decode_sockets(d: &mut Diags, node: &Node) -> Option<Sockets> {
    let entries = fields(d, node, SOCKETS_KEYS)?;
    let mut ok = true;
    let client = side(d, entries, "client", &mut ok);
    let server = side(d, entries, "server", &mut ok);
    ok.then_some(Sockets { client, server })
}

fn side(d: &mut Diags, entries: &[Entry], key: &str, ok: &mut bool) -> SocketSide {
    let Some(e) = get(entries, key) else { return SocketSide::default() };
    let Some(entries) = fields(d, &e.value, SIDE_KEYS) else {
        *ok = false;
        return SocketSide::default();
    };
    let mut s = SocketSide::default();
    for (name, slot, min, max) in [
        ("rcvbuf", &mut s.rcvbuf, 4 << 10, 16 << 20),
        ("sndbuf", &mut s.sndbuf, 4 << 10, 16 << 20),
        ("notsent_lowat", &mut s.notsent_lowat, 1, 16 << 20),
    ] {
        if let Some(v) = get(entries, name) {
            match typed(d, &v.value, |t| value::parse_size_between(t, name, min, max)) {
                Some(n) => *slot = Some(n),
                None => *ok = false,
            }
        }
    }
    s
}
