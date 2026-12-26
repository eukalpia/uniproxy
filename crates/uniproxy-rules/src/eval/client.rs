//! The actions on the connection of the client, and on the packets of the one to the server.

use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx;

use super::value::{Unsettled, address, low_bits, number};
use crate::edits::{EditedCtx, Edits};
use crate::rule::ClientAction;

/// Notes what the action makes of the connection: whoever runs the rules carries it out.
pub(super) fn change_client(action: &ClientAction, ctx: &dyn Ctx, may_change: bool, scratch: &mut Scratch, edits: &mut Edits) -> Result<(), Unsettled> {
    let view = EditedCtx::new(ctx, edits).with_may_change(may_change);
    match action {
        ClientAction::Address(end, expr) => {
            if let Some(ip) = address(expr, &view, scratch)? {
                // An IPv4 address is one however it is written: tables and lists know a client by it.
                edits.client_mut().end(*end).ip = Some(ip.to_canonical());
            }
        }
        // (The low 16 bits, as in HAProxy.)
        ClientAction::Port(end, expr) => {
            if let Some(port) = number(expr, &view, scratch)? {
                edits.client_mut().end(*end).port = Some(port as u16);
            }
        }
        ClientAction::Mark(to, value) => {
            if let Some(mark) = low_bits(value, &view, scratch)? {
                edits.packets_mut(*to).mark = Some(mark);
            }
        }
        // (The system keeps the low 8 bits.)
        ClientAction::Tos(to, value) => {
            if let Some(tos) = low_bits(value, &view, scratch)? {
                edits.packets_mut(*to).tos = Some(tos as u8);
            }
        }
    }
    Ok(())
}
