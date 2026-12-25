//! Stick tables in HTTP rules: `track-sc*`, `sc-inc-gpc*`, `sc-set-gpt*`, `sc-add-gpc`, and the
//! `sc*_*`, `src_*` and `table_*` reads. Tables are shared by all threads. A request's tracked
//! entries live in its [`StickState`] and are released (conn_cur) when the request ends.
//!
//! The `stick:` lines of a route (`stick match`, `on`, `store-request`, `store-response`) are
//! compiled and run by `uniproxy_core::stick::rules`, which TCP listeners use too.

// The protocol-neutral part lives in uniproxy-core, shared with TCP listeners.
pub use uniproxy_core::stick::{Tables, build_tables};
pub(crate) use uniproxy_core::stick::StickState;
pub(crate) use uniproxy_core::stick::rules::{RouteSticks, Sticking, clock};

use std::sync::Arc;

use uniproxy_acl::cond::AclSet;
use uniproxy_config::model::RuleText;
use uniproxy_core::lb::Server;
use uniproxy_core::stick::rules::{Reads, compile};

/// The stick lines of a route, compiled. HTTP reads the response, so `store-response` is allowed.
pub(crate) fn compile_sticks(texts: &[RuleText], acls: &AclSet, tables: &Tables, servers: &[Arc<Server>], errors: &mut Vec<String>) -> Option<Box<RouteSticks>> {
    compile(texts, acls, tables, servers, Reads::Request, errors)
}
