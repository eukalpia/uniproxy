//! Variables of a check (HAProxy section 2.8): `check.` ones live for one run of the check, and
//! `proc.` ones for the whole process. `set-var`, `set-var-fmt` and `unset-var` change them; a
//! format and an expression read them through the context of [`CheckCtx`].

use std::borrow::Cow;

use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx;
use uniproxy_acl::fact::Fact;
use uniproxy_acl::sample::Sample;
use uniproxy_config::model::{self, VarAction, VarValue};
use uniproxy_rules::vars::{VarCond, Vars};

use super::fmt::{Fmt, Sexpr};

/// The context that formats and expressions of a check see: its variables and the server.
pub struct CheckCtx<'a> {
    pub vars: &'a Vars,
    pub server: &'a str,
}

impl Ctx for CheckCtx<'_> {
    fn var(&self, name: &str) -> Option<Sample<'_>> {
        self.vars.get(name)
    }

    fn fact(&self, which: Fact) -> Option<Sample<'_>> {
        match which {
            Fact::ServerName => Some(Sample::Str(Cow::Borrowed(self.server.as_bytes()))),
            _ => None,
        }
    }
}

/// A compiled variable action.
#[derive(Debug, Clone)]
pub enum Action {
    Set { name: String, conds: Vec<VarCond>, value: Source },
    Unset(String),
}

fn cond(c: model::VarCond) -> VarCond {
    match c {
        model::VarCond::IfExists => VarCond::Exists,
        model::VarCond::IfNotExists => VarCond::NotExists,
        model::VarCond::IfSet => VarCond::Set,
        model::VarCond::IfNotSet => VarCond::NotSet,
        model::VarCond::IfEmpty => VarCond::Empty,
        model::VarCond::IfNotEmpty => VarCond::NotEmpty,
        model::VarCond::IfGt => VarCond::Gt,
        model::VarCond::IfLt => VarCond::Lt,
    }
}

/// What a `set-var` takes its value from.
#[derive(Debug, Clone)]
pub enum Source {
    Expr(Sexpr),
    Fmt(Fmt),
}

impl Action {
    /// Compiles the action. A name without a scope is an error here too, as the decoder checks it.
    pub fn compile(a: &VarAction, acls: &AclSet) -> Result<Action, String> {
        Ok(match a {
            VarAction::Unset { name } => Action::Unset(name.clone()),
            VarAction::Set { name, conds, value } => {
                let value = match value {
                    VarValue::Expr(text) => Source::Expr(Sexpr::compile(text, acls)?),
                    VarValue::Fmt(text) => Source::Fmt(Fmt::compile(text, acls)?),
                };
                Action::Set { name: name.clone(), conds: conds.iter().map(|c| cond(*c)).collect(), value }
            }
        })
    }

    /// Runs the action on `vars`. A value that does not come (the expression has no sample, a
    /// format fails) sets nothing, as HAProxy does.
    pub fn run(&self, vars: &mut Vars, server: &str, scratch: &mut Scratch) {
        match self {
            Action::Unset(name) => vars.put(name, None),
            Action::Set { name, conds, value } => {
                let ctx = CheckCtx { vars, server };
                let input = match value {
                    Source::Expr(e) => e.0.eval(&ctx, scratch).map(Sample::into_owned),
                    Source::Fmt(f) => {
                        let mut out = Vec::new();
                        f.render(&ctx, scratch, &mut out);
                        Some(Sample::Str(Cow::Owned(out)))
                    }
                };
                let Some(input) = input else { return };
                let current = vars.get(name);
                if conds.iter().all(|c| c.holds(name, false, current.as_ref(), &input)) {
                    vars.put(name, Some(input));
                }
            }
        }
    }
}
