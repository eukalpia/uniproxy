//! Log-format strings and sample expressions of a check, compiled when the configuration is
//! made. A check renders them with its variables and its server name (see `vars`).

use std::fmt;

use uniproxy_acl::cond::{AclSet, Expr};
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx;
use uniproxy_rules::LogFmt;
use uniproxy_rules::logfmt::RuleInfo;

/// A compiled log-format string.
#[derive(Clone)]
pub struct Fmt(LogFmt);

impl fmt::Debug for Fmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Fmt")
    }
}

impl Fmt {
    pub fn compile(text: &str, acls: &AclSet) -> Result<Fmt, String> {
        LogFmt::compile(text, acls, false).map(Fmt).map_err(|e| e.to_string())
    }

    /// The value as a header value or a URI renders: control bytes are escaped.
    pub fn render(&self, ctx: &dyn Ctx, scratch: &mut Scratch, out: &mut Vec<u8>) {
        self.0.render(ctx, &RuleInfo(ctx), scratch, out);
    }

    /// The bytes as they are, for what a check sends.
    pub fn render_raw(&self, ctx: &dyn Ctx, scratch: &mut Scratch, out: &mut Vec<u8>) {
        self.0.render_raw(ctx, &RuleInfo(ctx), scratch, out);
    }
}

/// A compiled sample expression (`set-var` with `expr`).
#[derive(Clone)]
pub struct Sexpr(pub Expr);

impl fmt::Debug for Sexpr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Sexpr")
    }
}

impl Sexpr {
    pub fn compile(text: &str, acls: &AclSet) -> Result<Sexpr, String> {
        acls.expr(text).map(Sexpr).map_err(|e| e.message)
    }
}
