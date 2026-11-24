//! HAProxy-style rule lists: `http-request`, `http-response`, `http-after-response`
//! (configuration.txt 4.3/4.4), parsed from HAProxy syntax and evaluated against
//! `uniproxy_acl::ctx::Ctx`.
//!
//! Contract with the HTTP layer (owned by the coordinator):
//!
//! ```text
//! RuleSet::parse(lines: &[(&str /*rule text*/, Pos)], acls: &AclSet, kind: Phase) -> Result<RuleSet, Vec<RuleError>>
//! RuleSet::eval(&self, ctx: &dyn Ctx, scratch: &mut Scratch, edits: &mut Edits) -> Verdict
//! Verdict::{Continue, Respond(Reply)}       // stop processing and answer (deny/return/redirect/auth/tarpit)
//! Edits: ordered header ops + start-line changes (path/query/uri/method/status/reason) + vars + log level,
//!        applied by the HTTP layer when it serializes the head
//! ```

#![forbid(unsafe_code)]
