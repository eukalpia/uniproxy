//! Compiled sample expressions: a fetch followed by converters, with the cast rules.

use std::fmt;

use super::parse::{Call, ParseError, err};
use super::registry::Registry;

use crate::cast::{cast, castable};
use crate::conv::{self, ConvDef, Effect, PrepEnv, Prepared, Scratch};
use crate::ctx::Ctx;
use crate::fetch::{ArgSpec, FetchDef, Volatility, check_args, check_names};
use crate::pattern::Method;
use crate::sample::{Arg, Kind, Sample};

// ---------------------------------------------------------------------------------------------
// Compiled sample expressions.
// ---------------------------------------------------------------------------------------------

#[derive(Clone)]
struct Step {
    def: &'static ConvDef,
    prep: Prepared,
}

/// A compiled sample expression: a fetch followed by converters.
#[derive(Clone)]
pub struct Expr {
    fetch: &'static FetchDef,
    fetch_args: Vec<Arg>,
    steps: Vec<Step>,
    out: Kind,
}

impl fmt::Debug for Expr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let convs: Vec<&str> = self.steps.iter().map(|s| s.def.name).collect();
        write!(f, "Expr({}", self.fetch.name)?;
        for c in convs {
            write!(f, ",{c}")?;
        }
        write!(f, " -> {:?})", self.out)
    }
}

/// The numbers of `jwt_verify*` for a token that could not be checked are not 0.
pub(super) const NOT_A_BOOL: &str = "a token that cannot be checked gives a negative number, which reads as true: compare with 1";

impl Expr {
    /// Whether it ends in the verdict on a token, where only 1 is good.
    pub(super) fn of_token(&self) -> bool {
        self.steps.last().is_some_and(|s| s.def.of_token())
    }

    /// The type of the sample this expression produces.
    pub fn out(&self) -> Kind {
        self.out
    }

    /// Tells `f` what the converters of this expression do besides their results.
    pub fn effects(&self, f: &mut dyn FnMut(Effect<'_>)) {
        self.steps.iter().for_each(|step| step.prep.data.effects(f));
    }

    /// The name of the fetch, if it reads the response.
    pub fn response_fetch(&self) -> Option<&'static str> {
        (self.fetch.of_response() && !self.names_server()).then_some(self.fetch.name)
    }

    /// The name of the fetch that starts the expression.
    pub fn fetch_name(&self) -> &'static str {
        self.fetch.name
    }

    /// Whether the fetch gives the same answer before any request (see
    /// [`crate::fetch::before_any_request`]).
    pub fn before_any_request(&self) -> bool {
        crate::fetch::before_any_request(self.fetch.name)
    }

    /// Whether the fetch is about the server or the connection to it.
    pub fn asks_of_server(&self) -> bool {
        self.fetch.of_server() && !self.names_server()
    }

    /// `srv_is_up(web/one)` and the like: whichever server answers this request.
    fn names_server(&self) -> bool {
        self.fetch.name.starts_with("srv_") && !self.fetch_args.is_empty()
    }

    /// The name of the fetch, if it reads a message that is gone once the answer is sent.
    pub fn message_fetch(&self) -> Option<&'static str> {
        self.fetch.of_message().then_some(self.fetch.name)
    }

    /// ACL matching: true when some value of the fetch, after the converters, satisfies
    /// `pred`. Multi-valued fetches (`hdr`, `cook`, ...) try every value, as HAProxy does;
    /// others behave like [`Expr::eval`]. A missing sample is `false`.
    pub fn eval_any<'c>(
        &self,
        ctx: &'c dyn Ctx,
        scratch: &mut Scratch,
        pred: &mut dyn FnMut(Sample<'c>) -> bool,
    ) -> bool {
        match self.fetch.each {
            Some(each) => each(ctx, &self.fetch_args, &mut |s| self.convert(s, ctx, scratch).is_some_and(&mut *pred)),
            None => self.eval(ctx, scratch).is_some_and(pred),
        }
    }

    /// Evaluates the expression. `None` means the sample is missing.
    pub fn eval<'c>(&self, ctx: &'c dyn Ctx, scratch: &mut Scratch) -> Option<Sample<'c>> {
        let s = (self.fetch.f)(ctx, &self.fetch_args)?;
        self.convert(s, ctx, scratch)
    }

    /// How the fetch's answer depends on buffered bytes (7.3.5). See [`Volatility`].
    pub fn volatility(&self) -> Volatility {
        crate::fetch::volatility(self.fetch, &self.fetch_args)
    }

    /// Evaluates the expression and reports whether its answer may still change because the
    /// context's buffer is still filling (`Ctx::payload_may_change`). A missing sample of a
    /// `Partial` fetch is one such case; a `Growing` fetch always is while data may arrive.
    pub fn eval_with_change<'c>(
        &self,
        ctx: &'c dyn Ctx,
        scratch: &mut Scratch,
    ) -> (Option<Sample<'c>>, bool) {
        let may = ctx.payload_may_change();
        let sample = self.eval(ctx, scratch);
        let changing = may
            && match self.volatility() {
                Volatility::Stable => false,
                Volatility::Partial => sample.is_none(),
                Volatility::Growing => true,
            };
        (sample, changing)
    }

    fn convert<'c>(&self, mut s: Sample<'c>, ctx: &'c dyn Ctx, scratch: &mut Scratch) -> Option<Sample<'c>> {
        for step in &self.steps {
            if !step.def.input.contains(&s.kind()) {
                s = cast(s, step.def.input[0])?;
            }
            s = (step.def.f)(s, &step.prep, ctx, scratch)?;
        }
        Some(s)
    }
}

/// Resolves a fetch name, accepting the ACL-only declinations (`hdr_beg` is `hdr` with `beg`).
/// Returns the fetch and the match method that the name implies, if any. In a condition `hdr` is of
/// the request even in a response rule, as in `acl_kws` of http_acl.c; elsewhere it follows the rule.
fn resolve_fetch(reg: &Registry, name: &str, allow_suffix: bool) -> Option<(&'static FetchDef, Option<Method>)> {
    let named = |name: &str| reg.fetch(if allow_suffix && name == "hdr" { "req.hdr" } else { name });
    if let Some(def) = named(name) {
        return Some((def, None));
    }
    if !allow_suffix {
        return None;
    }
    for (suffix, method) in [
        ("_beg", Method::Beg),
        ("_end", Method::End),
        ("_sub", Method::Sub),
        ("_dir", Method::Dir),
        ("_dom", Method::Dom),
        ("_reg", Method::Reg),
        ("_len", Method::Len),
    ] {
        if let Some(base) = name.strip_suffix(suffix)
            && let Some(def) = named(base)
        {
            return Some((def, Some(method)));
        }
    }
    None
}

fn check_arity(name: &str, spec: ArgSpec, got: usize) -> Result<(), String> {
    match spec {
        ArgSpec::None if got > 0 => Err(format!("'{name}' takes no arguments")),
        ArgSpec::Some { min, max } if got < usize::from(min) || got > usize::from(max) => Err(format!(
            "'{name}' expects {}..{} argument(s), got {got}",
            min, max
        )),
        _ => Ok(()),
    }
}

/// Compiles a sample expression from its calls. `pos` is for error messages.
pub(super) fn compile_expr(
    reg: &Registry,
    env: &PrepEnv,
    calls: &[Call],
    pos: usize,
    fetch_suffix: bool,
) -> Result<(Expr, Option<Method>), ParseError> {
    let first = calls.first().ok_or(ParseError { pos, message: "empty sample expression".into() })?;
    let (fdef, implied) = resolve_fetch(reg, &first.name, fetch_suffix).ok_or_else(|| ParseError {
        pos,
        message: format!("unknown sample fetch '{}'", first.name),
    })?;
    check_arity(fdef.name, fdef.args, first.args.len()).map_err(|m| ParseError { pos, message: m })?;
    if reg.is_builtin(fdef) {
        check_args(fdef, &first.args).map_err(|e| ParseError { pos, message: e.to_string() })?;
    }
    check_names(fdef, &first.args, env).map_err(|m| ParseError { pos, message: m })?;
    crate::fetch::note(fdef.name);
    // A suffix method only applies when nothing is converted afterwards (7.1).
    let implied = if calls.len() > 1 { None } else { implied };
    let mut out = fdef.out;
    let mut steps = Vec::new();
    for call in &calls[1..] {
        let def = reg.conv(&call.name).ok_or_else(|| ParseError {
            pos,
            message: format!("unknown converter '{}'", call.name),
        })?;
        let prep = conv::prepare(def, &call.args, env).map_err(|m| ParseError { pos, message: m })?;
        if def.name == "bool" && steps.last().is_some_and(|s: &Step| s.def.of_token()) {
            return err(pos, NOT_A_BOOL);
        }
        if !def.input.iter().any(|&k| castable(out, k)) {
            return err(
                pos,
                format!("converter '{}' expects {:?} input but gets {:?}", def.name, def.input, out),
            );
        }
        out = if crate::conv::keeps_type(def.name) { out } else { prep.out };
        steps.push(Step { def, prep });
    }
    Ok((
        Expr { fetch: fdef, fetch_args: first.args.clone(), steps, out },
        implied,
    ))
}
