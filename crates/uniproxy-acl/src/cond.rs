//! ACL declarations, conditions and sample expressions (configuration.txt 7.1 - 7.4).
//!
//! Three grammars, all built on one word splitter:
//!
//! 1. Words (section 2.2): the configuration line is cut into words at unquoted blanks. Single
//!    quotes are strong, double quotes are weak, and `\` escapes. An unknown escape keeps its
//!    backslash, so `\.` in a regex reaches the regex engine intact.
//! 2. Sample expressions (7.3, 7.3.1): `fetch(args)[,converter(args)]*`. Arguments inside
//!    parentheses are a second quoting level (`regsub("a,b","c",g)`).
//! 3. ACL lines and conditions (7.1, 7.2): `acl <name> <criterion> [flags] [op] [values]`,
//!    and `if|unless` expressions of named ACLs, `{ anonymous }` blocks, `!`, `||`/`or`, and
//!    implicit AND.
//!
//! A compiled [`Condition`] evaluates without allocating when no converter builds new bytes.
//! A missing sample (the fetch returns nothing) makes its test false; `!` then makes the
//! term true. The documentation does not define this case explicitly.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::ops::Not as _;
use std::sync::Arc;

use crate::cast::cast;
use crate::conv::{self, ConvDef, Prepared, PrepEnv, Scratch};
use crate::ctx::Ctx;
use crate::fetch::{self, ArgSpec, FetchDef, Volatility};
use crate::pattern::{IntOp, Method, PatternSet, PatternSetBuilder};
use crate::sample::{Arg, Kind, Sample};

/// A configuration error with the byte offset of the offending word in the parsed text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub pos: usize,
    pub message: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "at offset {}: {}", self.pos, self.message)
    }
}

impl std::error::Error for ParseError {}

fn err<T>(pos: usize, message: impl Into<String>) -> Result<T, ParseError> {
    Err(ParseError { pos, message: message.into() })
}

// ---------------------------------------------------------------------------------------------
// Word splitting (section 2.2).
// ---------------------------------------------------------------------------------------------

/// A word of a configuration line and where it starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Word {
    pub text: String,
    pub pos: usize,
}

/// Splits `line` into words. An unquoted `#` starts a comment.
pub fn split_words(line: &str) -> Result<Vec<Word>, ParseError> {
    let bytes = line.as_bytes();
    let mut words = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if matches!(bytes[i], b' ' | b'\t') {
            i += 1;
            continue;
        }
        if bytes[i] == b'#' {
            break;
        }
        let start = i;
        let mut text: Vec<u8> = Vec::new();
        while i < bytes.len() && !matches!(bytes[i], b' ' | b'\t') {
            match bytes[i] {
                b'#' => break,
                b'\'' => {
                    let close = bytes[i + 1..]
                        .iter()
                        .position(|&c| c == b'\'')
                        .ok_or(ParseError { pos: i, message: "unterminated single quote".into() })?;
                    text.extend_from_slice(&bytes[i + 1..i + 1 + close]);
                    i += close + 2;
                }
                b'"' => {
                    i += 1;
                    loop {
                        match bytes.get(i) {
                            None => return err(start, "unterminated double quote"),
                            Some(b'"') => {
                                i += 1;
                                break;
                            }
                            Some(b'\\') => {
                                let (decoded, used) = decode_escape(&bytes[i..], line, i)?;
                                text.extend_from_slice(&decoded);
                                i += used;
                            }
                            Some(&c) => {
                                text.push(c);
                                i += 1;
                            }
                        }
                    }
                }
                b'\\' => {
                    let (decoded, used) = decode_escape(&bytes[i..], line, i)?;
                    text.extend_from_slice(&decoded);
                    i += used;
                }
                c => {
                    text.push(c);
                    i += 1;
                }
            }
        }
        let text = String::from_utf8(text).map_err(|_| ParseError {
            pos: start,
            message: "word is not valid UTF-8".into(),
        })?;
        words.push(Word { text, pos: start });
    }
    Ok(words)
}

/// Decodes the escape at `bytes[0]` (a backslash). Returns the bytes and how many input bytes
/// were consumed. Unknown escapes keep the backslash and the following character.
fn decode_escape(bytes: &[u8], line: &str, pos: usize) -> Result<(Vec<u8>, usize), ParseError> {
    let Some(&next) = bytes.get(1) else {
        return Ok((vec![b'\\'], 1));
    };
    Ok(match next {
        b' ' | b'\t' | b'#' | b'\'' | b'"' | b'\\' | b'$' => (vec![next], 2),
        b'n' => (vec![b'\n'], 2),
        b'r' => (vec![b'\r'], 2),
        b't' => (vec![b'\t'], 2),
        b'x' => {
            let hex = bytes.get(2..4).and_then(|h| std::str::from_utf8(h).ok());
            match hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                Some(v) => (vec![v], 4),
                None => {
                    return Err(ParseError {
                        pos,
                        message: format!("invalid \\x escape in '{line}'"),
                    });
                }
            }
        }
        _ => {
            // Keep the backslash and the character after it, whole UTF-8 sequences included.
            let ch_len = std::str::from_utf8(&bytes[1..])
                .ok()
                .and_then(|s| s.chars().next())
                .map_or(1, char::len_utf8);
            let mut out = vec![b'\\'];
            out.extend_from_slice(&bytes[1..1 + ch_len]);
            (out, 1 + ch_len)
        }
    })
}

/// Splits `text` at top-level commas, leaving quotes and parentheses intact.
fn split_top(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut start = 0;
    for (i, c) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match quote {
            Some(q) => {
                if q == '"' && c == '\\' {
                    escaped = true;
                } else if c == q {
                    quote = None;
                }
            }
            None => match c {
                '\\' => escaped = true,
                '\'' | '"' => quote = Some(c),
                '(' => depth += 1,
                ')' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    out.push(&text[start..i]);
                    start = i + 1;
                }
                _ => {}
            },
        }
    }
    out.push(&text[start..]);
    out
}

/// Second-level unquoting of one call argument. Returns the value and whether it was quoted.
fn unquote_arg(raw: &str, pos: usize) -> Result<(String, bool), ParseError> {
    let mut out = String::with_capacity(raw.len());
    let mut quoted = false;
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                quoted = true;
                loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some(x) => out.push(x),
                        None => return err(pos, "unterminated quote in argument"),
                    }
                }
            }
            '"' => {
                quoted = true;
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            Some(e @ ('\\' | '"' | '\'' | ',' | '(' | ')' | ' ')) => out.push(e),
                            Some('n') => out.push('\n'),
                            Some('r') => out.push('\r'),
                            Some('t') => out.push('\t'),
                            Some(other) => {
                                out.push('\\');
                                out.push(other);
                            }
                            None => return err(pos, "unterminated quote in argument"),
                        },
                        Some(x) => out.push(x),
                        None => return err(pos, "unterminated quote in argument"),
                    }
                }
            }
            '\\' => match chars.next() {
                Some(e @ ('\\' | '"' | '\'' | ',' | '(' | ')' | ' ')) => out.push(e),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            },
            other => out.push(other),
        }
    }
    Ok((out, quoted))
}

/// Classifies an argument: an unquoted canonical decimal integer is [`Arg::Int`], anything else
/// is [`Arg::Str`]. Leading zeros keep the text, so `bin(0017)` still reaches the fetch as the
/// hex string "0017".
fn classify_arg(text: String, quoted: bool) -> Arg {
    if !quoted
        && let Ok(v) = text.parse::<i64>()
        && v.to_string() == text
    {
        return Arg::Int(v);
    }
    Arg::Str(text)
}

/// One `name(args)` call of a sample expression, before lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Call {
    name: String,
    args: Vec<Arg>,
    /// Whether the call had parentheses (a bare name has none).
    parens: bool,
}

fn parse_call(piece: &str, pos: usize) -> Result<Call, ParseError> {
    let (name, rest) = match piece.find('(') {
        Some(i) => (&piece[..i], Some(&piece[i..])),
        None => (piece, None),
    };
    if name.is_empty() {
        return err(pos, format!("empty converter or fetch name in '{piece}'"));
    }
    if !name
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b':'))
    {
        return err(pos, format!("invalid name '{name}'"));
    }
    let Some(rest) = rest else {
        return Ok(Call { name: name.to_owned(), args: Vec::new(), parens: false });
    };
    let Some(inner) = rest.strip_prefix('(').and_then(|r| r.strip_suffix(')')) else {
        return err(pos, format!("missing ')' in '{piece}'"));
    };
    let args = if inner.trim().is_empty() {
        Vec::new()
    } else {
        let mut out = Vec::new();
        for raw in split_top(inner) {
            let (value, quoted) = unquote_arg(raw, pos)?;
            out.push(classify_arg(value, quoted));
        }
        out
    };
    Ok(Call { name: name.to_owned(), args, parens: true })
}

/// Splits a sample expression into its calls: the fetch, then the converters.
fn parse_expr_calls(text: &str, pos: usize) -> Result<Vec<Call>, ParseError> {
    split_top(text).into_iter().map(|p| parse_call(p, pos)).collect()
}

// ---------------------------------------------------------------------------------------------
// Registry.
// ---------------------------------------------------------------------------------------------

/// The fetch and converter tables a compiler resolves names against. Defaults to the crate's
/// static tables; tests add stand-ins with [`Registry::with_fetch`].
#[derive(Clone, Default)]
pub struct Registry {
    fetches: Vec<&'static FetchDef>,
    convs: Vec<&'static ConvDef>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a fetch that takes precedence over the static table.
    pub fn with_fetch(mut self, def: &'static FetchDef) -> Self {
        self.fetches.push(def);
        self
    }

    /// Adds a converter that takes precedence over the static table.
    pub fn with_conv(mut self, def: &'static ConvDef) -> Self {
        self.convs.push(def);
        self
    }

    pub fn fetch(&self, name: &str) -> Option<&'static FetchDef> {
        self.fetches
            .iter()
            .copied()
            .find(|d| d.name == name)
            .or_else(|| fetch::lookup(name))
    }

    pub fn conv(&self, name: &str) -> Option<&'static ConvDef> {
        self.convs
            .iter()
            .copied()
            .find(|d| d.name == name)
            .or_else(|| conv::lookup(name))
    }
}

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

impl Expr {
    /// The type of the sample this expression produces.
    pub fn out(&self) -> Kind {
        self.out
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

/// Whether HAProxy's implicit cast can turn a sample of `from` into `to` (7.3 cast rules).
fn castable(from: Kind, to: Kind) -> bool {
    use Kind::*;
    from == to
        || matches!(
            (from, to),
            (Bool, Int) | (Bool, Str) | (Int, Bool) | (Int, Str) | (Ip, Int) | (Ip, Str)
                | (Str, Int) | (Str, Bool) | (Str, Ip) | (Str, Bin) | (Bin, Str)
        )
}

/// Resolves a fetch name, accepting the ACL-only declinations (`hdr_beg` is `hdr` with `beg`).
/// Returns the fetch and the match method that the name implies, if any.
fn resolve_fetch(reg: &Registry, name: &str, allow_suffix: bool) -> Option<(&'static FetchDef, Option<Method>)> {
    if let Some(def) = reg.fetch(name) {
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
            && let Some(def) = reg.fetch(base)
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
fn compile_expr(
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
        if !def.input.iter().any(|&k| castable(out, k)) {
            return err(
                pos,
                format!("converter '{}' expects {:?} input but gets {:?}", def.name, def.input, out),
            );
        }
        out = prep.out;
        steps.push(Step { def, prep });
    }
    Ok((
        Expr { fetch: fdef, fetch_args: first.args.clone(), steps, out },
        implied,
    ))
}

// ---------------------------------------------------------------------------------------------
// ACLs.
// ---------------------------------------------------------------------------------------------

#[derive(Clone)]
enum TestBody {
    Const(bool),
    Match { expr: Expr, set: Arc<PatternSet> },
}

/// One test of an ACL: an expression and the pattern list it is matched against.
#[derive(Clone)]
struct Test {
    body: TestBody,
}

impl Test {
    #[inline]
    fn eval(&self, ctx: &dyn Ctx, scratch: &mut Scratch) -> bool {
        match &self.body {
            TestBody::Const(b) => *b,
            TestBody::Match { expr, set } => expr.eval_any(ctx, scratch, &mut |s| set.matches(s)),
        }
    }

    /// Three-valued form of [`Test::eval`] (acl.c `acl_exec_cond`, `ACL_TEST_MISS`): a match is
    /// a pass; a non-match, or a missing sample, of data that may still change is a miss.
    fn eval_tri(&self, ctx: &dyn Ctx, scratch: &mut Scratch) -> Tri {
        match &self.body {
            TestBody::Const(b) => Tri::from(*b),
            TestBody::Match { expr, set } => {
                if expr.volatility() == Volatility::Stable {
                    return Tri::from(expr.eval_any(ctx, scratch, &mut |s| set.matches(s)));
                }
                let (sample, changing) = expr.eval_with_change(ctx, scratch);
                let matched = sample.is_some_and(|s| set.matches(s));
                if matched {
                    Tri::Pass
                } else if changing {
                    Tri::Miss
                } else {
                    Tri::Fail
                }
            }
        }
    }
}

/// A named or anonymous ACL: the OR of its declarations.
#[derive(Clone, Default)]
pub struct Acl {
    tests: Vec<Test>,
}

impl Acl {
    #[inline]
    pub fn eval(&self, ctx: &dyn Ctx, scratch: &mut Scratch) -> bool {
        self.tests.iter().any(|t| t.eval(ctx, scratch))
    }

    /// Three-valued OR of the declarations: a pass wins, then a miss.
    fn eval_tri(&self, ctx: &dyn Ctx, scratch: &mut Scratch) -> Tri {
        let mut any_miss = false;
        for t in &self.tests {
            match t.eval_tri(ctx, scratch) {
                Tri::Pass => return Tri::Pass,
                Tri::Miss => any_miss = true,
                Tri::Fail => {}
            }
        }
        if any_miss { Tri::Miss } else { Tri::Fail }
    }
}

/// The result of a condition while its data may still change: `Miss` means "not decided yet"
/// (HAProxy `ACL_TEST_MISS`), and the caller waits for more data or the final call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tri {
    Pass,
    Fail,
    Miss,
}

/// Negation. A miss stays a miss.
impl std::ops::Not for Tri {
    type Output = Tri;
    fn not(self) -> Tri {
        match self {
            Tri::Pass => Tri::Fail,
            Tri::Fail => Tri::Pass,
            Tri::Miss => Tri::Miss,
        }
    }
}

impl From<bool> for Tri {
    fn from(b: bool) -> Tri {
        if b { Tri::Pass } else { Tri::Fail }
    }
}

/// Patterns from a file are added in order; `-M` files contribute only their first column.
fn load_pattern_file(
    name: &str,
    env: &PrepEnv,
    map_mode: bool,
) -> Result<Vec<String>, String> {
    let (optional, rest) = if let Some(r) = name.strip_prefix("opt@") {
        (true, r)
    } else {
        (false, name.strip_prefix("file@").unwrap_or(name))
    };
    let path: PathBuf = match env.base_dir {
        Some(base) if Path::new(rest).is_relative() => base.join(rest),
        _ => PathBuf::from(rest),
    };
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(_) if optional => return Ok(Vec::new()),
        Err(e) => return Err(format!("cannot read pattern file '{}': {e}", path.display())),
    };
    let mut out = Vec::new();
    for raw in text.split('\n') {
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        if raw.starts_with('#') {
            continue;
        }
        let line = raw.trim_start_matches([' ', '\t']);
        if line.is_empty() {
            continue;
        }
        let key = if map_mode {
            line.split([' ', '\t']).next().unwrap_or(line)
        } else {
            line.trim_end_matches([' ', '\t'])
        };
        out.push(key.to_owned());
    }
    Ok(out)
}

/// Flags that take an argument or stand alone.
const FLAG_NAMES: &[&str] = &["-i", "-f", "-m", "-n", "-M", "-u", "--"];

/// Builds the test of one ACL body: `criterion [flags] [op] [values]`.
fn build_test(reg: &Registry, env: &PrepEnv, words: &[Word]) -> Result<Test, ParseError> {
    let crit = words.first().ok_or(ParseError { pos: 0, message: "missing criterion".into() })?;
    // Constant ACLs (7.4 TRUE and FALSE) have no sample.
    if crit.text == "always_true" || crit.text == "always_false" {
        if words.len() > 1 {
            return err(words[1].pos, format!("'{}' takes no pattern", crit.text));
        }
        return Ok(Test { body: TestBody::Const(crit.text == "always_true") });
    }
    let calls = parse_expr_calls(&crit.text, crit.pos)?;
    let (expr, implied) = compile_expr(reg, env, &calls, crit.pos, true)?;
    let rest = &words[1..];

    // The explicit `-m` is found first, because it decides whether an operator is valid.
    let mut explicit: Option<(Method, usize)> = None;
    let mut i = 0;
    let mut forced = false;
    while i < rest.len() {
        let w = &rest[i].text;
        if !forced && w == "--" {
            forced = true;
        } else if !forced && w == "-m" {
            let m = rest.get(i + 1).ok_or(ParseError {
                pos: rest[i].pos,
                message: "-m needs a matching method".into(),
            })?;
            let method = Method::from_name(&m.text).ok_or_else(|| ParseError {
                pos: m.pos,
                message: format!("unknown matching method '{}'", m.text),
            })?;
            if explicit.is_some() {
                return err(rest[i].pos, "several -m matching methods given");
            }
            explicit = Some((method, m.pos));
            i += 1;
        }
        i += 1;
    }

    let method = match explicit {
        Some((m, _)) => m,
        None => match implied {
            Some(m) => m,
            None => Method::default_for(expr.out()).ok_or_else(|| ParseError {
                pos: crit.pos,
                message: "binary sample needs an explicit -m matching method".into(),
            })?,
        },
    };
    if !method.accepts(expr.out()) {
        return err(
            crit.pos,
            format!("matching method {method:?} cannot match a {:?} sample", expr.out()),
        );
    }
    let op_allowed = matches!(method, Method::Int | Method::Len);

    let mut builder = PatternSetBuilder::new(method);
    let mut icase = false;
    let mut map_mode = false;
    let mut forced = false;
    let mut op: Option<IntOp> = None;
    let mut count = 0usize;
    let mut i = 0;
    while i < rest.len() {
        let w = &rest[i];
        if !forced && w.text == "--" {
            forced = true;
            i += 1;
            continue;
        }
        if !forced && w.text.starts_with('-') && FLAG_NAMES.contains(&w.text.as_str()) {
            match w.text.as_str() {
                "-i" => icase = true,
                "-n" | "-u" => {}
                "-M" => map_mode = true,
                "-m" => i += 1,
                "-f" => {
                    let file = rest.get(i + 1).ok_or(ParseError {
                        pos: w.pos,
                        message: "-f needs a file name".into(),
                    })?;
                    for pat in load_pattern_file(&file.text, env, map_mode)
                        .map_err(|m| ParseError { pos: file.pos, message: m })?
                    {
                        builder
                            .push(&pat, icase, op)
                            .map_err(|m| ParseError { pos: file.pos, message: m })?;
                        count += 1;
                    }
                    i += 1;
                }
                _ => {}
            }
            i += 1;
            continue;
        }
        if op_allowed
            && !forced
            && let Some(o) = IntOp::from_name(&w.text)
        {
            op = Some(o);
            i += 1;
            continue;
        }
        builder
            .push(&w.text, icase, op)
            .map_err(|m| ParseError { pos: w.pos, message: m })?;
        count += 1;
        i += 1;
    }
    let needs_values = !matches!(method, Method::Found | Method::Bool);
    if needs_values && count == 0 {
        return err(crit.pos, "this ACL declares no pattern");
    }
    let set = builder.build().map_err(|m| ParseError { pos: crit.pos, message: m })?;
    Ok(Test { body: TestBody::Match { expr, set: Arc::new(set) } })
}

/// The predefined ACLs of section 7.4, as bodies compiled on demand.
const PREDEFINED: &[(&str, &str)] = &[
    ("FALSE", "always_false"),
    ("TRUE", "always_true"),
    ("HTTP", "req.proto_http"),
    ("HTTP_1.0", "req.ver -m str 1.0"),
    ("HTTP_1.1", "req.ver -m str 1.1"),
    ("HTTP_2.0", "req.ver -m str 2.0"),
    ("HTTP_3.0", "req.ver -m str 3.0"),
    ("HTTP_CONTENT", "req.hdr_val(content-length) -m int gt 0"),
    ("HTTP_URL_ABS", "url -m reg ^[^/:]*://"),
    ("HTTP_URL_SLASH", "url -m beg /"),
    ("HTTP_URL_STAR", "url -m str *"),
    ("LOCALHOST", "src 127.0.0.1/8 ::1"),
    ("METH_CONNECT", "method -m str CONNECT"),
    ("METH_DELETE", "method -m str DELETE"),
    ("METH_GET", "method -m str GET HEAD"),
    ("METH_HEAD", "method -m str HEAD"),
    ("METH_OPTIONS", "method -m str OPTIONS"),
    ("METH_POST", "method -m str POST"),
    ("METH_PUT", "method -m str PUT"),
    ("METH_TRACE", "method -m str TRACE"),
    ("RDP_COOKIE", "req.rdp_cookie_cnt -m int gt 0"),
    ("REQ_CONTENT", "req.len -m int gt 0"),
    ("WAIT_END", "wait_end"),
];

/// Names that are always defined (7.4) and can be used in conditions without declaration.
pub fn is_predefined(name: &str) -> bool {
    PREDEFINED.iter().any(|(n, _)| *n == name)
}

// ---------------------------------------------------------------------------------------------
// The ACL set: declarations, predefined ACLs and condition parsing.
// ---------------------------------------------------------------------------------------------

/// A set of named ACLs and the compiler for `acl` lines, conditions and sample expressions.
#[derive(Clone)]
pub struct AclSet {
    registry: Registry,
    base_dir: Option<PathBuf>,
    named: HashMap<String, Arc<Acl>>,
    /// Compiled once per process for the standard registry and shared by every set (a config
    /// with 500 sites has 500 sets); compiled per set for a custom registry.
    predefined: Arc<Predefined>,
}

type Predefined = HashMap<&'static str, Result<Arc<Acl>, String>>;

/// One term of a condition: an ACL, optionally negated.
#[derive(Clone)]
struct Term {
    negated: bool,
    acl: Arc<Acl>,
}

/// A compiled condition: an OR of AND-groups of [`Term`]s, optionally inverted (`unless`).
#[derive(Clone)]
pub struct Condition {
    groups: Vec<Vec<Term>>,
    unless: bool,
}

impl Condition {
    /// Evaluates the condition. Does not allocate on the path of matching expressions.
    #[inline]
    pub fn eval(&self, ctx: &dyn Ctx, scratch: &mut Scratch) -> bool {
        let mut hit = false;
        for group in &self.groups {
            let mut all = true;
            for term in group {
                if term.acl.eval(ctx, scratch) == term.negated {
                    all = false;
                    break;
                }
            }
            if all {
                hit = true;
                break;
            }
        }
        hit != self.unless
    }

    /// Three-valued evaluation (Kleene logic over the terms): a `Fail` in an AND group, a `Pass`
    /// in the OR of groups, and `unless` are decisive; a `Miss` is kept while nothing decides.
    /// Agrees with [`Condition::eval`] whenever no fetch depends on data that may still change.
    pub fn eval_tri(&self, ctx: &dyn Ctx, scratch: &mut Scratch) -> Tri {
        let mut hit = Tri::Fail;
        let mut any_miss = false;
        for group in &self.groups {
            let mut all = Tri::Pass;
            for term in group {
                let t = term.acl.eval_tri(ctx, scratch);
                let t = if term.negated { t.not() } else { t };
                match t {
                    Tri::Fail => {
                        all = Tri::Fail;
                        break;
                    }
                    Tri::Miss => all = Tri::Miss,
                    Tri::Pass => {}
                }
            }
            match all {
                Tri::Pass => {
                    hit = Tri::Pass;
                    break;
                }
                Tri::Miss => any_miss = true,
                Tri::Fail => {}
            }
        }
        if hit != Tri::Pass && any_miss {
            hit = Tri::Miss;
        }
        if self.unless { hit.not() } else { hit }
    }
}

impl Default for AclSet {
    fn default() -> Self {
        Self::new()
    }
}

impl AclSet {
    /// An empty set with the static fetch and converter tables.
    pub fn new() -> Self {
        Self::with_registry(Registry::new())
    }

    pub fn with_registry(registry: Registry) -> Self {
        static SHARED: std::sync::OnceLock<Arc<Predefined>> = std::sync::OnceLock::new();
        let standard = registry.fetches.is_empty() && registry.convs.is_empty();
        let mut set = AclSet { registry, base_dir: None, named: HashMap::new(), predefined: Arc::default() };
        set.predefined = if standard {
            SHARED.get_or_init(|| Arc::new(set.compile_predefined())).clone()
        } else {
            Arc::new(set.compile_predefined())
        };
        set
    }

    fn compile_predefined(&self) -> Predefined {
        PREDEFINED
            .iter()
            .map(|(name, body)| {
                let compiled = self
                    .compile_body(body)
                    .map(Arc::new)
                    .map_err(|e| format!("predefined ACL {name} is not available: {e}"));
                (*name, compiled)
            })
            .collect()
    }

    /// Sets the directory that relative `-f` and `map` file names are resolved against.
    pub fn with_base_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.base_dir = Some(dir.into());
        self
    }

    fn env(&self) -> PrepEnv<'_> {
        PrepEnv { base_dir: self.base_dir.as_deref() }
    }

    fn compile_body(&self, body: &str) -> Result<Acl, ParseError> {
        let words = split_words(body)?;
        Ok(Acl { tests: vec![build_test(&self.registry, &self.env(), &words)?] })
    }

    /// Adds one `acl <name> <criterion> ...` line. A second line with the same name adds another
    /// test to it, and the tests are ORed (7.1).
    pub fn add_line(&mut self, line: &str) -> Result<(), ParseError> {
        let words = split_words(line)?;
        let (kw, name, body) = match words.as_slice() {
            [kw, name, body @ ..] => (kw, name, body),
            _ => return err(0, "an acl line needs a name and a criterion"),
        };
        if kw.text != "acl" {
            return err(kw.pos, format!("expected 'acl', got '{}'", kw.text));
        }
        if !valid_acl_name(&name.text) {
            return err(name.pos, format!("invalid ACL name '{}'", name.text));
        }
        if body.is_empty() {
            return err(name.pos, format!("ACL '{}' needs a criterion", name.text));
        }
        let test = build_test(&self.registry, &self.env(), body)?;
        let entry = self.named.entry(name.text.clone()).or_default();
        Arc::make_mut(entry).tests.push(test);
        Ok(())
    }

    /// Looks up a name: a declared ACL first, then a predefined one.
    fn lookup(&self, name: &str, pos: usize) -> Result<Arc<Acl>, ParseError> {
        if let Some(a) = self.named.get(name) {
            return Ok(Arc::clone(a));
        }
        match self.predefined.get(name) {
            Some(Ok(a)) => Ok(Arc::clone(a)),
            Some(Err(m)) => err(pos, m.clone()),
            None => err(pos, format!("no such ACL '{name}'")),
        }
    }

    /// Compiles a condition: the words of `if`/`unless` and what follows, or the bare condition.
    pub fn condition(&self, text: &str) -> Result<Condition, ParseError> {
        let mut words = split_words(text)?;
        let mut unless = false;
        if let Some(first) = words.first() {
            match first.text.as_str() {
                "if" => {
                    words.remove(0);
                }
                "unless" => {
                    unless = true;
                    words.remove(0);
                }
                _ => {}
            }
        }
        let mut groups: Vec<Vec<Term>> = Vec::new();
        let mut current: Vec<Term> = Vec::new();
        let mut i = 0;
        while i < words.len() {
            let w = &words[i];
            if w.text == "||" || w.text == "or" {
                if current.is_empty() {
                    return err(w.pos, format!("'{}' without a condition before it", w.text));
                }
                groups.push(std::mem::take(&mut current));
                i += 1;
                continue;
            }
            let (negated, body_text, body_pos) = if w.text == "!" {
                let next = words.get(i + 1).ok_or(ParseError {
                    pos: w.pos,
                    message: "'!' without a condition after it".into(),
                })?;
                i += 1;
                (true, next.text.as_str(), next.pos)
            } else if let Some(rest) = w.text.strip_prefix('!') {
                (true, rest, w.pos + 1)
            } else {
                (false, w.text.as_str(), w.pos)
            };
            let acl = if body_text == "{" {
                // An anonymous ACL: the words up to the closing brace.
                let start = i + 1;
                let close = words[start..]
                    .iter()
                    .position(|x| x.text == "}")
                    .map(|p| p + start)
                    .ok_or(ParseError { pos: body_pos, message: "unterminated '{' (braces must be separate words)".into() })?;
                let inner = &words[start..close];
                if inner.is_empty() {
                    return err(body_pos, "empty anonymous ACL");
                }
                i = close;
                Arc::new(Acl { tests: vec![build_test(&self.registry, &self.env(), inner)?] })
            } else if body_text == "}" {
                return err(body_pos, "'}' without '{'");
            } else if body_text.starts_with('{') || body_text.ends_with('}') {
                return err(body_pos, "braces must be separate words");
            } else {
                self.lookup(body_text, body_pos)?
            };
            current.push(Term { negated, acl });
            i += 1;
        }
        if current.is_empty() {
            return match groups.last() {
                Some(_) => err(text.len(), "'||' without a condition after it"),
                None => err(0, "missing condition"),
            };
        }
        groups.push(current);
        Ok(Condition { groups, unless })
    }

    /// Compiles a sample expression (`fetch(args)[,conv(args)]*`), as used by actions.
    pub fn expr(&self, text: &str) -> Result<Expr, ParseError> {
        let calls = parse_expr_calls(text, 0)?;
        compile_expr(&self.registry, &self.env(), &calls, 0, false).map(|(e, _)| e)
    }
}

fn valid_acl_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b':'))
}
