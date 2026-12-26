//! Whose an answer is: that of everybody who asks for the same, or that of one client. Whatever makes an answer one for
//! its client alone is named here and nowhere else. Such an answer is never stored, and nobody else gets it.
//!
//! It is seen bit by bit: something is known of the request already ([`may_be_for_all`]), something when the head of
//! the answer is there and what is to be done with it, and the rest only at its end ([`is_for_one`] both times).

use super::recode::Recoder;
use crate::decide::Plan;
use crate::service::ProxyRoute;

/// Whether others may wait for the answer to the request of `plan`, and `false` when that cannot be told before the
/// answer has come to its end.
pub(super) fn may_be_for_all(plan: &Plan, route: &ProxyRoute) -> bool {
    // What a server says to one who is signed in on the connection is for that one. And a page that is put together is
    // for its visitor, if there is any command in it.
    !plan.proves_connection && route.ssi.is_none()
}

/// Whether the server has not answered at all what it was asked, and only does not want the request like that: one of
/// early data (425, RFC 8470). Whoever comes after the handshake gets another answer.
pub(super) fn is_for_early_data(status: u16) -> bool {
    status == crate::early::TOO_EARLY
}

/// Whether an answer is for its client, as far as it has come: it has a cookie of ours (`with_cookie`), or `body` puts
/// something into it that was made for the request.
pub(super) fn is_for_one(with_cookie: bool, body: Option<&Recoder>) -> bool {
    with_cookie || body.is_some_and(Recoder::is_for_one)
}
