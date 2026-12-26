//! The ACL set: declarations, predefined ACLs, and the parser for `acl`, `if` and `expr`.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::acl::Acl;
use super::build::build_test;
use super::condition::{Condition, Term};
use super::expr::{Expr, compile_expr};
use super::parse::{ParseError, err, parse_expr_calls, split_words};
use super::predefined::PREDEFINED;
use super::registry::Registry;

use uniproxy_pace::Limits;

use crate::conv::{Effect, PrepEnv};
use crate::lists::{Columns, Lists, List};
use crate::names::Names;

// ---------------------------------------------------------------------------------------------
// The ACL set: declarations, predefined ACLs and condition parsing.
// ---------------------------------------------------------------------------------------------

/// A set of named ACLs and the compiler for `acl` lines, conditions and sample expressions.
#[derive(Clone)]
pub struct AclSet {
    registry: Registry,
    base_dir: Option<PathBuf>,
    /// The stick tables there are; `None`: not known, and no name is checked.
    tables: Option<Arc<HashSet<String>>>,
    /// The frontends and the backends there are, when that is known.
    names: Option<Arc<Names>>,
    /// The lists that `-f`, `map` and rules name.
    lists: Arc<Lists>,
    /// The bandwidth limits that rules name.
    bandwidth: Arc<Limits>,
    named: HashMap<String, Arc<Acl>>,
    /// Compiled once per process for the standard registry and shared by every set (a config
    /// with 500 sites has 500 sets); compiled per set for a custom registry.
    predefined: Arc<Predefined>,
    /// Disables opening new files from disk when compiling runtime expressions.
    no_file_reads: bool,
    no_environment: bool,
}

type Predefined = HashMap<&'static str, Result<Arc<Acl>, String>>;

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
        let mut set = AclSet { registry, base_dir: None, tables: None, names: None, lists: Arc::default(), bandwidth: Arc::default(), named: HashMap::new(), predefined: Arc::default(), no_file_reads: false, no_environment: false };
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

    /// The directory of [`AclSet::with_base_dir`].
    pub fn base_dir(&self) -> Option<&Path> {
        self.base_dir.as_deref()
    }

    /// Names the stick tables there are, so that a rule for another one is an error.
    pub fn with_tables(mut self, names: impl IntoIterator<Item = String>) -> Self {
        self.tables = Some(Arc::new(names.into_iter().collect()));
        self
    }

    /// Names the frontends and the backends there are, so that a rule for another one is an error.
    pub fn with_names(mut self, names: Names) -> Self {
        self.names = Some(Arc::new(names));
        self
    }

    /// Shares the lists with other sets: a name stands for the same list in all of them.
    pub fn with_lists(mut self, lists: Arc<Lists>) -> Self {
        self.lists = lists;
        self
    }

    pub fn lists(&self) -> &Arc<Lists> {
        &self.lists
    }

    /// Says which bandwidth limits there are (`set-bandwidth-limit`).
    pub fn with_bandwidth(mut self, limits: Arc<Limits>) -> Self {
        self.bandwidth = limits;
        self
    }

    pub fn bandwidth(&self) -> &Arc<Limits> {
        &self.bandwidth
    }

    /// A file or a map, opened at configuration time with the columns it must have (see
    /// [`Lists::open`]): the error says what is wrong with it.
    pub fn open_list(&self, name: &str, columns: Columns) -> Result<Arc<List>, String> {
        self.env().list(name, columns)
    }

    /// Forbids opening new files from disk during compilation (for runtime-supplied expressions).
    /// Already-loaded lists in `self.lists()` and `virt@` lists remain usable.
    pub fn without_file_reads(mut self) -> Self {
        self.no_file_reads = true;
        self
    }

    /// Forbids `env` in what is compiled from now on: for expressions of those who may not see the
    /// whole environment of the process (`show env` hides the secrets in it).
    pub fn without_environment(mut self) -> Self {
        self.no_environment = true;
        self
    }

    /// Whether compiling rules or expressions with this set may read new files from disk.
    pub fn file_reads_allowed(&self) -> bool {
        !self.no_file_reads
    }

    fn env(&self) -> PrepEnv<'_> {
        PrepEnv { base_dir: self.base_dir.as_deref(), tables: self.tables.as_deref(), names: self.names.as_deref(), lists: Some(&self.lists), acls: Some(&self.named), no_file_reads: self.no_file_reads, no_environment: self.no_environment }
    }

    /// Checks the table of `track-sc`: it has to exist, and without a name there has to be
    /// exactly one.
    pub fn check_table(&self, name: Option<&str>) -> Result<(), String> {
        match (name, &self.tables) {
            (Some(n), _) => self.env().check_table(n),
            (None, Some(t)) if t.len() != 1 => Err(format!("there are {} stick tables: name one with 'table <name>'", t.len())),
            (None, _) => Ok(()),
        }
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

    /// Compiles a condition: the words of `if`/`unless` and what follows, or the bare condition. It
    /// is not the condition of a rule: a converter that does something else than give its result
    /// (see [`Effect`]) has nowhere to do it, and is refused.
    pub fn condition(&self, text: &str) -> Result<Condition, ParseError> {
        let condition = self.rule_condition(text)?;
        no_effects(|f| condition.effects(f))?;
        Ok(condition)
    }

    /// Compiles the condition of a rule, see [`AclSet::condition`].
    pub fn rule_condition(&self, text: &str) -> Result<Condition, ParseError> {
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

    /// Compiles a sample expression (`fetch(args)[,conv(args)]*`) that is not a rule's: a converter
    /// with an effect is refused, as in [`AclSet::condition`].
    pub fn expr(&self, text: &str) -> Result<Expr, ParseError> {
        let expr = self.rule_expr(text)?;
        no_effects(|f| expr.effects(f))?;
        Ok(expr)
    }

    /// Compiles a sample expression of a rule.
    pub fn rule_expr(&self, text: &str) -> Result<Expr, ParseError> {
        let calls = parse_expr_calls(text, 0)?;
        compile_expr(&self.registry, &self.env(), &calls, 0, false).map(|(e, _)| e)
    }
}

/// An error when what `walk` goes through has an effect.
fn no_effects(walk: impl FnOnce(&mut dyn FnMut(Effect<'_>))) -> Result<(), ParseError> {
    let mut found = None;
    walk(&mut |effect| {
        found.get_or_insert(effect.converter());
    });
    match found {
        Some(converter) => err(0, format!("{converter}: only a rule can have this converter")),
        None => Ok(()),
    }
}

fn valid_acl_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b':'))
}
