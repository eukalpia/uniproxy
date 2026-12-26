//! `tcp-response content` on a TCP listener: the rules see the first bytes of the server, within the
//! `inspect-delay`, before they reach the client. What is read here is what the client gets first, and
//! the tunnel goes on from there. What the client says goes to the server all the while.

use std::time::Duration;

use uniproxy_acl::conv::Scratch;
use uniproxy_buf::Buf;
use uniproxy_rt::{self as rt, AsyncStream, Flow, Parting, Stage};
use uniproxy_rules::{Edits, Suspend, TcpVerdict};

use crate::client_ctx::{ClientCtx, Wire};
use crate::front_rules::parting;
use crate::pace::{Pace, Way};
use crate::pipe::End;
use crate::tcp_rules::{Place, TcpRules, seen};
use crate::visit::Visit;

/// The most bytes of the server the rules may read (as for the request: the buffer of HAProxy).
const MAX_INSPECT: usize = 16 * 1024;

/// Runs the `tcp-response` rules on what `server` says at first, and gives that to `client` if they let
/// it. `Some`: how the tunnel ends instead.
pub(crate) async fn on_first_bytes<C: AsyncStream, S: AsyncStream>(r: &TcpRules, at: &Place<'_>, (client, server): (&C, &S), visit: &Visit, pace: &Pace, flow: &Flow) -> Option<End> {
    let mut head = Vec::new();
    let edits = match judge(r, at, server, visit, &mut head, flow).await {
        Ok(edits) => edits,
        Err(how) => {
            visit.session.part(how);
            return Some(End::Refused);
        }
    };
    Wire::Session(&visit.session).follow(edits.client());
    pace.follow(edits.bandwidth());
    visit.later.replace(Some(Box::new(edits)));
    if head.is_empty() {
        return None;
    }
    // The bytes read here are paced too, as the bytes that follow them.
    pace.turn(Way::Down, head.len(), |until| flow.moves(until)).await;
    flow.set_stage(Stage::Sink);
    if client.send_all(Buf::from_vec(head)).await.0.is_err() {
        return Some(End::ClientLost);
    }
    flow.moves(rt::now());
    None
}

/// Reads from `server` into `head` until the rules have decided. `Err`: they end the connection.
async fn judge(r: &TcpRules, at: &Place<'_>, server: &impl AsyncStream, visit: &Visit, head: &mut Vec<u8>, flow: &Flow) -> Result<Edits, Parting> {
    let delay = r.response.inspect_delay().unwrap_or(Duration::ZERO);
    let deadline = rt::now() + delay;
    let mut edits = Edits::default();
    let mut scratch = Scratch::default();
    let mut eof = false;
    loop {
        // Without an inspect delay the rules decide on the first bytes that come (as HAProxy does when
        // the data arrives), and on whatever is there when the server ends.
        let ready = !head.is_empty() || eof;
        let final_call = eof || head.len() >= MAX_INSPECT || (delay.is_zero() && ready) || (!delay.is_zero() && rt::now() >= deadline);
        let verdict = {
            let ctx = ClientCtx { response: Some(head.as_slice()), may_change: !final_call, ..seen(at, visit) };
            r.response.eval_tcp(&ctx, &mut scratch, &mut edits, final_call)
        };
        if let (TcpVerdict::NeedMoreData, Some(Suspend::Lookup), Some(question)) =
            (&verdict, edits.suspended(), edits.wanted().cloned())
        {
            let answer = r.lookups.answer_for(&question, visit.ends.client.ip()).await;
            edits.learn(question, answer);
            continue;
        }
        match verdict {
            // Nothing is decided yet: a rule that did not match on the bytes there are may match on more.
            TcpVerdict::NeedMoreData | TcpVerdict::Continue if !final_call => {}
            verdict => return parting(&verdict).map_or(Ok(edits), Err),
        }
        let read = server.recv(rt::buf_pool().get());
        let arrived = if delay.is_zero() {
            Some(read.await)
        } else {
            rt::timeout(deadline.saturating_duration_since(rt::now()), read).await.ok()
        };
        match arrived {
            Some((Ok(n), b)) if n > 0 => {
                head.extend_from_slice(b.as_slice());
                flow.came(n);
                flow.moves(rt::now());
            }
            Some(_) => eof = true,
            None => {} // the delay is over: the next round is final
        }
    }
}
