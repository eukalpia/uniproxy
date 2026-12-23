//! Converters that ask the proxy about a named server or frontend at the time of the request:
//! `srv_is_up`, `srv_queue` and `fe_exists`. The name is the input sample; the answers are those
//! of the fetches of the same facts (`srv_is_up(<server>)`, `srv_queue(<server>)`, `fe_conn`).

use std::borrow::Cow;

use super::{Prepared, Scratch, bytes_of};
use crate::ctx::Ctx;
use crate::sample::Sample;

/// The name in the input, when it is text. A name that is not UTF-8 is no name of the proxy.
fn name_of<'a>(s: Sample<'a>) -> Option<Cow<'a, str>> {
    match bytes_of(s)? {
        Cow::Borrowed(b) => std::str::from_utf8(b).ok().map(Cow::Borrowed),
        Cow::Owned(b) => String::from_utf8(b).ok().map(Cow::Owned),
    }
}

/// `srv_is_up`: whether the server (`[<backend>/]<server>`) takes traffic. An unknown server
/// fails, as in HAProxy.
pub(super) fn c_srv_is_up<'s>(s: Sample<'s>, _: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let name = name_of(s)?;
    let up = c.counter("srv_is_up", Some(&name))?;
    Some(Sample::Bool(up == 1))
}

/// `srv_queue`: how many requests wait for the server.
pub(super) fn c_srv_queue<'s>(s: Sample<'s>, _: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let name = name_of(s)?;
    c.counter("srv_queue", Some(&name)).map(Sample::Int)
}

/// `fe_exists`: whether there is a frontend of that name. The answer is false for any other
/// name, the empty one included, as HAProxy's `proxy_fe_by_name` gives NULL for it.
pub(super) fn c_fe_exists<'s>(s: Sample<'s>, _: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Some(name) = name_of(s) else { return Some(Sample::Bool(false)) };
    Some(Sample::Bool(c.counter("fe_exists", Some(&name)).is_some_and(|v| v == 1)))
}
