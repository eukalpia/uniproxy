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
//! Verdict::{Reject, Vanish}                 // break off the connection of the client (reject/silent-drop)
//! Edits: ordered header ops + start-line changes (path/query/uri/method/status/reason) + vars + log level,
//!        applied by the HTTP layer when it serializes the head
//! ```

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

pub mod edits;
pub mod eval;
pub mod logfmt;
pub mod matrix;
pub mod parse;
pub mod rule;
pub mod spoe;
pub mod sticking;
mod uri;
pub mod vars;

pub use edits::{DoLog, same_field};
pub use edits::{AgentCall, AgentOutcome, Answer, Bandwidth, ClientEdits, EditedCtx, Edits, Header, LogLevel, Lookup, MOST_BODY, Moved, Packets, Priority, Question, SpoeEdits, StickOp, Suspend, TimeoutKind};
pub use eval::{Reply, TcpVerdict, Verdict};
pub use logfmt::{LogFmt, LogFmtError};
pub use matrix::NOT_IMPLEMENTED;
pub use rule::{ErrorPage, Phase, Pos, RuleError, RuleSet};
pub use sticking::{StickKind, StickRule, parse_sticks};
pub use vars::Vars;
