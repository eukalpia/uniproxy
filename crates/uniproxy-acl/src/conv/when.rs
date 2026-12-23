//! `when(<condition>[,<args>...])` (configuration.txt 7.3.1): the input sample when the condition
//! holds, nothing otherwise.

use std::sync::Arc;

use super::{Data, PrepEnv, Prepared, Scratch};
use crate::cond::Acl;
use crate::ctx::Ctx;
use crate::fact::Fact;
use crate::fetch::FetchDef;
use crate::sample::{Arg, Sample};

/// What the converter asks.
#[derive(Clone)]
pub enum Test {
    /// `error`: the exchange went wrong, as the log level sees it. Known once the request is over.
    Error,
    /// `forwarded`, `processed`: a backend answered.
    Forwarded,
    /// `toapplet`: there are no applets, so never.
    ToApplet,
    /// `stopping`: the `stopping` fetch.
    Stopping(&'static FetchDef),
    /// `acl(<name>)`: the named ACL, evaluated inline.
    Acl(Arc<Acl>),
}

/// The test and whether its answer is negated (`!error`, and `normal`, which is `!error`).
#[derive(Clone)]
pub struct Spec {
    pub test: Test,
    pub negate: bool,
}

impl std::fmt::Debug for Spec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "when(negate={})", self.negate)
    }
}

pub(super) fn prep_when(args: &[Arg], env: &PrepEnv) -> Result<Data, String> {
    let Some(Arg::Str(word)) = args.first() else {
        return Err("expects a condition".into());
    };
    let (negate, word) = match word.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, word.as_str()),
    };
    let test = match word {
        "error" => Test::Error,
        "normal" => return Ok(spec(Test::Error, !negate)),
        "forwarded" | "processed" => Test::Forwarded,
        "toapplet" => Test::ToApplet,
        "stopping" => Test::Stopping(crate::fetch::lookup("stopping").ok_or("no fetch 'stopping'")?),
        "acl" => {
            let name = match args.get(1) {
                Some(Arg::Str(name)) => name,
                _ => return Err("acl needs the name of an ACL".into()),
            };
            let acl = env.acls.and_then(|acls| acls.get(name)).ok_or_else(|| format!("there is no acl '{name}'"))?;
            Test::Acl(Arc::clone(acl))
        }
        other => return Err(format!("unknown condition '{other}'")),
    };
    if args.len() > 1 && word != "acl" {
        return Err(format!("'{word}' takes no argument"));
    }
    Ok(spec(test, negate))
}

fn spec(test: Test, negate: bool) -> Data {
    Data::When(Box::new(Spec { test, negate }))
}

fn fact_bool(ctx: &dyn Ctx, which: Fact) -> Option<bool> {
    match ctx.fact(which)? {
        Sample::Bool(b) => Some(b),
        _ => None,
    }
}

/// The input when the condition holds. A condition that the proxy cannot answer yet (`error` before
/// the request is over) gives no sample, whether it is negated or not.
pub(super) fn c_when<'s>(s: Sample<'s>, p: &Prepared, ctx: &dyn Ctx, scratch: &mut Scratch) -> Option<Sample<'s>> {
    let Data::When(spec) = &p.data else { return None };
    let answer = match &spec.test {
        Test::Error => fact_bool(ctx, Fact::Anomaly)?,
        Test::Forwarded => fact_bool(ctx, Fact::Forwarded)?,
        Test::ToApplet => false,
        Test::Stopping(def) => matches!((def.f)(ctx, &[]), Some(Sample::Bool(true))),
        Test::Acl(acl) => acl.eval(ctx, scratch),
    };
    (answer != spec.negate).then_some(s)
}
