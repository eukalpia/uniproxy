//! The stick rules of a route: `stick match`, `stick on`, `stick store-request` and
//! `stick store-response` lines in HAProxy syntax, without the word `stick`. A rule names a
//! sample expression, an optional table and an optional condition. What they do to a request
//! is decided by the HTTP layer (`uniproxy-http`), which holds the tables.

use uniproxy_acl::cond::{AclSet, Condition, Expr, ParseError, split_words};

use crate::rule::{Pos, RuleError};

/// What a stick rule does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StickKind {
    /// `stick match`: the server stored under the key picks the server of the request.
    Match,
    /// `stick store-request`: the key is stored once the server has answered.
    StoreRequest,
    /// `stick store-response`: the key is taken from the response and stored with the server.
    StoreResponse,
}

/// One stick rule, compiled.
pub struct StickRule {
    /// Index of the line in the list given to [`parse_sticks`].
    pub line: usize,
    pub kind: StickKind,
    pub expr: Expr,
    /// The table's name; `None` means the only table of the configuration.
    pub table: Option<String>,
    pub condition: Option<Condition>,
}

/// Parses the stick lines of a route, in order. `stick on` gives a match rule and then a
/// store-request rule, as HAProxy does. Every line is checked; all errors are returned.
pub fn parse_sticks(lines: &[(&str, Pos)], acls: &AclSet) -> Result<Vec<StickRule>, Vec<RuleError>> {
    let mut rules = Vec::new();
    let mut errors = Vec::new();
    for (index, (text, pos)) in lines.iter().enumerate() {
        match parse_line(text, acls) {
            Ok(mut more) => {
                more.iter_mut().for_each(|r| r.line = index);
                rules.append(&mut more);
            }
            Err(e) => errors.push(RuleError { pos: pos.clone(), offset: e.pos, message: e.message }),
        }
    }
    if errors.is_empty() { Ok(rules) } else { Err(errors) }
}

fn err<T>(pos: usize, message: impl Into<String>) -> Result<T, ParseError> {
    Err(ParseError { pos, message: message.into() })
}

/// The rules of one line: one, or two for `stick on`.
fn parse_line(text: &str, acls: &AclSet) -> Result<Vec<StickRule>, ParseError> {
    let words = split_words(text)?;
    let Some(kw) = words.first() else {
        return err(0, "an empty stick line");
    };
    let kinds: &[StickKind] = match kw.text.as_str() {
        "match" => &[StickKind::Match],
        "store-request" => &[StickKind::StoreRequest],
        "store-response" => &[StickKind::StoreResponse],
        "on" => &[StickKind::Match, StickKind::StoreRequest],
        other => return err(kw.pos, format!("unknown stick action '{other}': match, on, store-request or store-response")),
    };
    let Some(pattern) = words.get(1) else {
        return err(kw.pos, format!("'stick {}' needs a sample expression", kw.text));
    };
    let cond_at = words.iter().position(|w| w.text == "if" || w.text == "unless").filter(|&i| i > 1);
    let args_end = cond_at.unwrap_or(words.len());
    let mut table = None;
    match &words[2..args_end] {
        [] => {}
        [t, name] if t.text == "table" => {
            acls.check_table(Some(&name.text)).or_else(|why| err(name.pos, why))?;
            table = Some(name.text.clone());
        }
        [t, ..] if t.text == "table" => return err(t.pos, "'table' takes one name"),
        [w, ..] => return err(w.pos, format!("unexpected argument '{}'", w.text)),
    }
    let mut out = Vec::with_capacity(kinds.len());
    for &kind in kinds {
        // `stick on` gives two rules; each compiles its own expression and condition.
        let expr = acls.expr(&pattern.text).map_err(|e| ParseError { pos: pattern.pos + e.pos, message: e.message })?;
        if kind != StickKind::StoreResponse
            && let Some(name) = expr.response_fetch()
        {
            return err(pattern.pos, format!("'{name}' reads the response, which is not known to 'stick {}'", kw.text));
        }
        let condition = match cond_at {
            Some(i) => {
                let start = words[i].pos;
                Some(acls.condition(&text[start..]).map_err(|e| ParseError { pos: start + e.pos, message: e.message })?)
            }
            None => None,
        };
        out.push(StickRule { line: 0, kind, expr, table: table.clone(), condition });
    }
    Ok(out)
}
