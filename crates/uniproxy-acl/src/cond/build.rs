//! Building the test of one `acl` line: criterion, flags, operator and patterns.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::acl::{Test, TestBody};
use super::expr::compile_expr;
use super::parse::{ParseError, Word, err, parse_expr_calls};
use super::registry::Registry;

use crate::conv::PrepEnv;
use crate::pattern::{IntOp, Method, PatternSetBuilder};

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

/// The explicit `-m` of an ACL body, if any, with the position of its method name. The
/// flags end at `--`.
fn explicit_method(rest: &[Word]) -> Result<Option<(Method, usize)>, ParseError> {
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
    Ok(explicit)
}

/// Adds the patterns of an ACL body to `builder` and returns how many were added. The flags
/// (`-i`, `-n`, `-u`, `-M`, `-m`, `-f`) apply to the patterns after them, and `--` ends them.
/// With `op_allowed`, an integer operator (`gt`, `eq`, ...) is read as such.
fn add_patterns(builder: &mut PatternSetBuilder, rest: &[Word], env: &PrepEnv, op_allowed: bool) -> Result<usize, ParseError> {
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
    Ok(count)
}

/// Builds the test of one ACL body: `criterion [flags] [op] [values]`.
pub(super) fn build_test(reg: &Registry, env: &PrepEnv, words: &[Word]) -> Result<Test, ParseError> {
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

    let explicit = explicit_method(rest)?;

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
    let count = add_patterns(&mut builder, rest, env, op_allowed)?;
    let needs_values = !matches!(method, Method::Found | Method::Bool);
    if needs_values && count == 0 {
        return err(crit.pos, "this ACL declares no pattern");
    }
    let set = builder.build().map_err(|m| ParseError { pos: crit.pos, message: m })?;
    Ok(Test { body: TestBody::Match { expr, set: Arc::new(set) } })
}
