//! A server with `redirect` (HAProxy `redir`): a client that only wants to read something is told
//! to fetch it there itself.

use uniproxy_core::pace::Pace;

use super::{Exchange, Fail, Outlet, Request};
use crate::decide::Plan;
use crate::head::split_target;
use crate::reply::{Pages, serialize};

/// Answers with the place where the server at `prefix` has what is asked for. Returns whether the
/// client connection stays usable.
pub(super) async fn answer<O: Outlet>(out: &mut O, prefix: &str, request: &Request, plan: &Plan, pages: Pages<'_>, ex: &mut Exchange) -> Result<bool, Fail> {
    let keep = request.whole && !plan.client_close;
    // As the rules have left it.
    let target = request.head.split(|&b| b == b' ').nth(1).unwrap_or(b"/");
    let place = [prefix.as_bytes(), &split_target(target).1].concat();
    let fields = [(&b"cache-control"[..], &b"no-cache"[..]), (b"location", &place)];
    (ex.status, ex.term) = (302, "LC");
    let page = pages.finish(serialize(302, b"Found", fields.into_iter(), b"", !keep), !keep, ex);
    ex.status = crate::reply::status_of(&page);
    *ex.bytes_out.get_mut() += page.len() as u64;
    out.answer(page, plan.client_head, &Pace::default()).await.map_err(|_| Fail::Gone("CD"))?;
    Ok(keep)
}
