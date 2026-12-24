//! Stick tables in HTTP rules: `track-sc*`, `sc-inc-gpc*`, `sc-set-gpt*`, `sc-add-gpc`, and the
//! `sc*_*`, `src_*` and `table_*` reads. Tables are shared by all threads. A request's tracked
//! entries live in its [`StickState`] and are released (conn_cur) when the request ends.
//!
//! The `stick:` lines of a route (`stick match`, `on`, `store-request`, `store-response`) are
//! in [`route`] and [`sticking`]: the server a stored entry names is the server that answers.

mod route;
mod sticking;

// The protocol-neutral part lives in uniproxy-core, shared with TCP listeners.
pub use uniproxy_core::stick::{Tables, build_tables};
pub(crate) use uniproxy_core::stick::{key, StickState};
pub(crate) use route::{RouteSticks, compile as compile_sticks};
pub(crate) use sticking::{Sticking, clock};
