//! The integration tests of the crate, in one program: every program of its own would take
//! seconds to link. `scripts/check-tests.sh` tells about a file that is missing here.

mod bandwidth;
mod bench;
mod common;
mod edited_ctx_forwards;
mod eval;
mod logfmt;
mod logfmt_alias;
mod logfmt_builtin;
mod logfmt_prop;
mod logfmt_sd;
mod parse;
mod sticking;
mod prop;
mod redirect_safety;
mod rewrite_target;
mod tcp_eval;
mod tcp_parse;
mod tcp_set_var;
mod response_headers;
mod timing_parse;
mod vars;
