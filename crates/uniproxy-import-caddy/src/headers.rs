//! `header`, `request_header`, `header_up` and `header_down`.
//!
//! Caddy writes the fields of `header` into the answer before anybody answers, and what the server says is added
//! to them; with `defer`, `>`, `-` and `?` they are written over the finished answer, the outermost last. Here all
//! rules run on the finished answer. So a field that is written at once is added to those of a server, and what one
//! directive takes back from another before it is settled here.

use crate::cond::{Atom, Cond, Dep, Deps};
use crate::flow::{Flow, Item, Rule, State};
use crate::tree::{Spot, Stmt};
use crate::values::Format;
use crate::words::{ident, word};

#[derive(Debug, Clone, PartialEq)]
pub enum Op {
    Set(Format),
    Add(Format),
    /// The rest of the `del-header` rule.
    Delete,
    /// The rest of the `replace-header` rule: the expression and the text.
    Replace(String),
    /// Only if the answer has no such field.
    Default(Format),
}

/// One operation on a field of the answer.
#[derive(Debug, Clone, PartialEq)]
pub struct HeadOp {
    pub name: String,
    pub op: Op,
    /// Of variables and other things that stay the same up to the answer.
    pub cond: Cond,
    /// Over the finished answer.
    pub deferred: bool,
    /// Those of one block have one number, and those of a later one a higher one.
    pub block: usize,
    pub spot: Spot,
}

/// Who gives the answer of a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Proxy,
    Files,
    /// The proxy itself, by a rule.
    Own,
}

/// What two fields of one name would mean.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    /// There is one: that of the server, or else that of the configuration.
    Single,
    /// About how long an answer is kept, which is not meant for the errors of the proxy.
    Cache,
    /// Clients take the first of them.
    First,
    Rest,
}

fn class(name: &str) -> Class {
    match name.to_ascii_lowercase().as_str() {
        "content-type" | "content-encoding" | "content-language" | "content-disposition" | "etag" | "last-modified" | "location" | "date" | "age" | "server" | "retry-after" => Class::Single,
        "cache-control" | "expires" | "pragma" | "cdn-cache-control" | "surrogate-control" => Class::Cache,
        "strict-transport-security" => Class::First,
        _ => Class::Rest,
    }
}

/// Whether each route writes the rule by itself: what it says depends on who answers there.
fn is_by_route(op: &HeadOp) -> bool {
    matches!(class(&op.name), Class::Single | Class::Cache) && op.op != Op::Delete
}

/// The variables that say that a rule of the site has answered, or one of a route.
const ANSWERED: &str = "txn.answered";
const ANSWERED_IN_ROUTE: &str = "txn.answered_here";

/// Fields that frame a message or belong to the connection: nobody but the proxy writes them.
fn is_framing(name: &str) -> bool {
    ["connection", "content-length", "transfer-encoding", "keep-alive", "upgrade", "te", "trailer", "proxy-connection"].iter().any(|n| n.eq_ignore_ascii_case(name))
}

fn is_token(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// The variable that says that a route has its own word about a field that the site writes.
fn own_var(name: &str) -> String {
    format!("txn.own_{}", ident(name))
}

/// The words of a line of headers: the sign, the name, and up to two values.
struct Line {
    sign: Option<char>,
    name: String,
    values: Vec<String>,
}

impl Line {
    fn of(name: &str, values: &[&str]) -> Line {
        let sign = name.chars().next().filter(|c| matches!(c, '+' | '-' | '?' | '>'));
        let name = name[sign.map_or(0, char::len_utf8)..].trim_end_matches(':');
        Line { sign, name: name.to_owned(), values: values.iter().map(|v| (*v).to_owned()).collect() }
    }
}

impl Flow<'_, '_> {
    /// The name of a field, if a rule may write it.
    fn field(&mut self, line: &Line, spot: &Spot) -> bool {
        let bare = if line.sign == Some('-') { line.name.trim_matches('*') } else { &line.name };
        if !is_token(bare) {
            spot.error(self.cx.diags, format!("имя заголовка \"{}\" не переносится", line.name));
            return false;
        }
        if is_framing(bare) {
            spot.warn(self.cx.diags, format!("{}: этот заголовок пишет сам прокси, строка не переносится", line.name));
            return false;
        }
        if line.values.len() > 2 {
            spot.error(self.cx.diags, "заголовок: лишние слова (значение с пробелами пишется в кавычках)");
            return false;
        }
        true
    }

    /// `header`.
    pub fn header(&mut self, st: &mut State, item: &Item, cond: Cond) {
        let args = item.texts();
        let mut lines: Vec<(Line, Spot)> = Vec::new();
        let mut deferred = false;
        let mut answers = Cond::always();
        if let [name, values @ ..] = args.as_slice() {
            lines.push((Line::of(name, values), item.spot().clone()));
        }
        for sub in item.stmt.body() {
            match sub.name() {
                "defer" => deferred = true,
                "match" => {
                    deferred = true;
                    let Some(cond) = self.answers(sub) else { return };
                    answers = cond;
                }
                name => lines.push((Line::of(name, &sub.args()), sub.spot.clone())),
            }
        }
        // One of these makes the whole block wait. (`?` has a block of its own.)
        deferred |= lines.iter().any(|(l, _)| matches!(l.sign, Some('-' | '>')));
        // (Who has been answered before does not come to this line.)
        let cond = if st.thinned { self.noted(st, cond, item.spot()) } else { self.kept(st, cond, item.spot()) };
        let Ok(cond) = cond.and(&answers) else { return };
        let mut ops = Vec::new();
        for (line, spot) in lines {
            if !self.field(&line, &spot) {
                continue;
            }
            let value = line.values.first().cloned().unwrap_or_default();
            let op = match (line.sign, line.values.len()) {
                (Some('-'), _) => Op::Delete,
                (Some('?'), _) => match self.format_for_later(st, &value, &spot) {
                    Some(value) => Op::Default(value),
                    None => continue,
                },
                (_, 2) => {
                    if !deferred {
                        spot.warn(self.cx.diags, format!("замена в {} без > и без defer: Caddy делает её до ответа, когда заголовка сервера ещё нет, и она ничего не меняет. Здесь она не нужна тоже", line.name));
                        continue;
                    }
                    match self.replacement(&value, &line.values[1], &spot) {
                        Some(rest) => Op::Replace(rest),
                        None => continue,
                    }
                }
                (sign, _) => match self.format_for_later(st, &value, &spot) {
                    Some(value) if sign == Some('+') => Op::Add(value),
                    Some(value) => Op::Set(value),
                    None => continue,
                },
            };
            // (Caddy makes a handler of their own of the defaults, behind that of the others.)
            let is_default = matches!(op, Op::Default(_));
            ops.push(HeadOp { name: line.name, op, cond: cond.clone(), deferred: deferred || is_default, block: self.blocks + usize::from(is_default), spot });
        }
        self.blocks += 2;
        // The order in which a block works, whatever that of its lines.
        ops.sort_by_key(|op| match op.op {
            Op::Add(_) => 0,
            Op::Set(_) => 1,
            Op::Delete => 2,
            Op::Replace(_) => 3,
            Op::Default(_) => 4,
        });
        if st.at_site { self.site.heads.extend(ops) } else { st.heads.extend(ops) }
    }

    /// A condition on the answer: `match status 2xx`, or a block with `status` and `header`.
    pub fn answers(&mut self, stmt: &Stmt) -> Option<Cond> {
        let lines: Vec<(Vec<&str>, &Spot)> = match stmt.block {
            Some(_) => stmt.body().iter().map(|s| (s.words.iter().map(|w| w.text.as_str()).collect(), &s.spot)).collect(),
            None => vec![(stmt.args(), &stmt.spot)],
        };
        let mut out = Cond::always();
        for (words, spot) in lines {
            let cond = match words.as_slice() {
                ["status", codes @ ..] if !codes.is_empty() => {
                    let mut ranges = Vec::new();
                    for code in codes {
                        let Some(range) = status_range(code) else {
                            spot.error(self.cx.diags, format!("status: \"{code}\" — не код и не вид 2xx"));
                            return None;
                        };
                        ranges.push(range);
                    }
                    Cond::of(Atom::new(&format!("status {}", ranges.join(" ")), []))
                }
                ["header", name] if name.starts_with('!') && is_token(&name[1..]) => Cond::of(Atom::new(&format!("res.fhdr({}) -m found", &name[1..]), []).not()),
                ["header", name] | ["header", name, "*"] if is_token(name) => Cond::of(Atom::new(&format!("res.fhdr({name}) -m found"), [])),
                ["header", name, value] if is_token(name) => {
                    let (how, text) = match (value.strip_prefix('*'), value.strip_suffix('*')) {
                        (Some(rest), Some(_)) => ("sub", rest.strip_suffix('*').unwrap_or(rest)),
                        (Some(rest), None) => ("end", rest),
                        (None, Some(rest)) => ("beg", rest),
                        (None, None) => ("str", *value),
                    };
                    Cond::of(Atom::new(&format!("res.fhdr({name}) -m {how} {}", crate::words::patterns([text])), []))
                }
                _ => {
                    spot.error(self.cx.diags, "условие на ответ: переносятся status и header");
                    return None;
                }
            };
            out = out.and(&cond).ok()?;
        }
        Some(out)
    }

    /// The expression and the text of a `replace-header` rule, which puts the text in the place of the whole
    /// field: what stands around the match is kept.
    fn replacement(&mut self, find: &str, with: &str, spot: &Spot) -> Option<String> {
        if crate::values::has_placeholder(find) {
            spot.error(self.cx.diags, "замена: подстановка в выражении не переносится");
            return None;
        }
        let re = match regex::Regex::new(find) {
            Ok(re) => re,
            Err(_) => {
                spot.error(self.cx.diags, format!("замена: выражение \"{find}\" не разбирается"));
                return None;
            }
        };
        let groups = re.captures_len() - 1;
        if groups + 3 > 9 {
            spot.error(self.cx.diags, "замена: в выражении больше 6 групп");
            return None;
        }
        let with = with_groups(with, &re, 2);
        if with.iter().any(|p| matches!(p, Part::Text(t) if crate::values::has_placeholder(t))) {
            spot.error(self.cx.diags, "замена: подстановка в новом значении не переносится");
            return None;
        }
        if with.iter().any(|p| matches!(p, Part::Text(t) if t.contains('\\'))) {
            spot.error(self.cx.diags, "замена: \\ в новом значении не переносится");
            return None;
        }
        let text: String = with
            .iter()
            .map(|p| match p {
                Part::Text(text) => crate::words::literal(text),
                Part::Group(n) => format!("\\{n}"),
            })
            .collect();
        Some(format!("{} {}", word(&format!("(?s)^(.*?)({find})(.*)$")), word(&format!("\\1{text}\\{}", groups + 3))))
    }

    /// `request_header`, and `header_up` of a proxy.
    pub fn request_headers(&mut self, st: &mut State, name: &str, values: &[&str], cond: &Cond, spot: &Spot) {
        let line = Line::of(name, values);
        if !self.field(&line, spot) {
            return;
        }
        let name = &line.name;
        let changes = Deps::from([Dep::Header(name.to_ascii_lowercase())]);
        let text = match (line.sign, line.values.as_slice()) {
            (Some('-'), _) => match deletion(name) {
                Some(rule) => rule,
                None => {
                    spot.error(self.cx.diags, "удалить все заголовки запроса нельзя");
                    return;
                }
            },
            (Some('?'), _) => {
                spot.error(self.cx.diags, "? бывает только у заголовков ответа");
                return;
            }
            (_, [find, with]) => match self.replacement(find, with, spot) {
                Some(rest) => format!("replace-header {name} {rest}"),
                None => return,
            },
            (sign, values) => {
                let value = values.first().map_or("", String::as_str);
                let Some(value) = self.format(st, value, spot) else { return };
                format!("{} {name} {}", if sign == Some('+') { "add-header" } else { "set-header" }, value.word())
            }
        };
        self.rule(st, text, cond.clone(), changes, spot);
    }

    /// `header_down`: on the answer of the server, before anything else is done with it.
    pub fn answer_header(&mut self, st: &mut State, name: &str, values: &[&str], spot: &Spot) -> Option<Rule> {
        let line = Line::of(name, values);
        if !self.field(&line, spot) {
            return None;
        }
        let name = &line.name;
        let text = match (line.sign, line.values.as_slice()) {
            (Some('-'), _) => deletion(name)?,
            (Some('?'), _) => {
                spot.error(self.cx.diags, "header_down: ? здесь не бывает");
                return None;
            }
            (_, [find, with]) => format!("replace-header {name} {}", self.replacement(find, with, spot)?),
            (sign, values) => {
                let value = self.format_for_later(st, values.first().map_or("", String::as_str), spot)?;
                format!("{} {name} {}", if sign == Some('+') { "add-header" } else { "set-header" }, value.word())
            }
        };
        Some(Rule { text, cond: Cond::always(), changes: Deps::new(), spot: spot.clone() })
    }

    /// The rules for the headers of a route: those on the answer of a server or a file, and those on every answer.
    pub fn heads_of(&mut self, st: &State, kind: Kind) -> (Vec<Rule>, Vec<Rule>) {
        let (mut response, mut after) = (Vec::new(), Vec::new());
        let here: Vec<HeadOp> = st.heads.iter().filter(|op| !is_by_route(op)).cloned().collect();
        // The route has the last word on a field that the site writes at once. (The rules of the site come after
        // those of the route.)
        for op in &here {
            let is_over = matches!(op.op, Op::Set(_) | Op::Delete) || op.deferred && matches!(op.op, Op::Add(_));
            let site_has = self.site.heads.iter().any(|s| !s.deferred && same_field(&op.name, &s.name));
            if is_over && site_has {
                for name in self.site.heads.iter().filter(|s| !s.deferred && same_field(&op.name, &s.name)).map(|s| own_var(&s.name)).collect::<std::collections::BTreeSet<_>>() {
                    let rule = Rule { text: format!("set-var({name}) bool(true)"), cond: op.cond.clone(), changes: Deps::new(), spot: op.spot.clone() };
                    if !after.contains(&rule) {
                        after.push(rule);
                    }
                    if !self.owned.contains(&name) {
                        self.owned.push(name);
                    }
                }
            }
        }
        after.extend(rules(&here, kind, &[]));
        // These depend on who answers, so that they are written route by route.
        let single: Vec<HeadOp> = self.site.heads.iter().chain(&st.heads).filter(|op| is_by_route(op)).cloned().collect();
        let mut special = rules(&single, kind, &[]);
        if kind == Kind::Files {
            // (An error page is not the file that they speak of.)
            let found = Cond::of(Atom::new("status lt 400", []));
            special.iter_mut().for_each(|r| r.cond = r.cond.and(&found).unwrap_or_else(|_| r.cond.clone()));
        }
        if kind == Kind::Own { after.extend(special) } else { response.extend(special) }
        if kind != Kind::Own && st.pending.iter().any(|r| r.text.contains(ANSWERED_IN_ROUTE)) {
            after.extend(of_answers(&single, ANSWERED_IN_ROUTE));
        }
        // What the route has been chosen by need not be asked again.
        for list in [&mut response, &mut after] {
            list.retain_mut(|rule: &mut Rule| {
                rule.cond = rule.cond.given(&st.cond);
                !rule.cond.is_never()
            });
        }
        (response, after)
    }

    /// A rule is about to answer the requests of `cond`: those on the answer of a server or a file, with the
    /// fields that each route writes by itself, will not run.
    pub fn mark_answer(&mut self, st: &mut State, cond: Cond, spot: &Spot) {
        if self.site.heads.iter().chain(&st.heads).any(is_by_route) {
            self.answered |= st.at_site;
            let var = if st.at_site { ANSWERED } else { ANSWERED_IN_ROUTE };
            self.rule(st, format!("set-var({var}) bool(true)"), cond, [], spot);
        }
    }

    /// The text of a rule of a route that becomes one of the site.
    pub fn marked_for_site(&mut self, text: String) -> String {
        if !text.contains(ANSWERED_IN_ROUTE) {
            return text;
        }
        self.answered = true;
        text.replace(ANSWERED_IN_ROUTE, ANSWERED)
    }

    /// The rules of the site for the fields that all of its routes have.
    pub fn site_heads(&mut self) {
        let all: Vec<HeadOp> = self.site.heads.iter().filter(|op| !is_by_route(op)).cloned().collect();
        self.site.after = rules(&all, Kind::Proxy, &self.owned);
        if self.answered {
            let single: Vec<HeadOp> = self.site.heads.iter().filter(|op| is_by_route(op)).cloned().collect();
            self.site.after.extend(of_answers(&single, ANSWERED));
        }
    }

    /// The value of a field that is written for all answers from here, if it is a text and the same for all.
    pub fn written(&self, st: &State, name: &str) -> Option<String> {
        let last = self.site.heads.iter().chain(&st.heads).rfind(|op| op.name.eq_ignore_ascii_case(name) && op.cond.is_always())?;
        match &last.op {
            Op::Set(value) | Op::Default(value) => value.plain.clone(),
            _ => None,
        }
    }
}

/// The rules for the answers that `var` tells of.
fn of_answers(ops: &[HeadOp], var: &str) -> Vec<Rule> {
    let answered = Cond::of(Atom::is_set(var));
    rules(ops, Kind::Own, &[]).into_iter().map(|r| Rule { cond: r.cond.and(&answered).unwrap_or(r.cond), ..r }).collect()
}

/// Whether what is written about `pattern` is about the field `name`.
fn same_field(pattern: &str, name: &str) -> bool {
    let (pattern, name) = (pattern.to_ascii_lowercase(), name.to_ascii_lowercase());
    match (pattern.strip_prefix('*'), pattern.strip_suffix('*')) {
        (Some(rest), Some(_)) => name.contains(rest.trim_end_matches('*')),
        (Some(rest), None) => name.ends_with(rest),
        (None, Some(rest)) => name.starts_with(rest),
        (None, None) => name == pattern,
    }
}

fn deletion(name: &str) -> Option<String> {
    let bare = name.trim_matches('*');
    if bare.is_empty() {
        return None;
    }
    Some(match (name.starts_with('*'), name.ends_with('*')) {
        (true, true) => format!("del-header {bare} -m sub"),
        (true, false) => format!("del-header {bare} -m end"),
        (false, true) => format!("del-header {bare} -m beg"),
        (false, false) => format!("del-header {bare}"),
    })
}

/// Those of one name that are written at once, each with the condition under which no later one takes its place.
/// `None`: that would be longer than anybody can read.
fn settled<'a>(ops: &[&'a HeadOp]) -> Option<Vec<(&'a HeadOp, Cond)>> {
    let mut taken = Cond::never();
    let mut out = Vec::new();
    for op in ops.iter().rev() {
        let cond = op.cond.and(&taken.not().ok()?).ok()?;
        if let Op::Set(_) = &op.op {
            taken = taken.or(op.cond.clone()).ok()?;
        }
        if cond.size() > 12 {
            return None;
        }
        if !cond.is_never() {
            out.push((*op, cond));
        }
    }
    out.reverse();
    Some(out)
}

/// The rule for a field that is written at once, whose value is a word, and its condition.
fn rule_at_once(op: &HeadOp, value: &str, cond: Cond, kind: Kind) -> (String, Cond) {
    let name = &op.name;
    match (class(name), kind) {
        _ if matches!(op.op, Op::Add(_)) => (format!("add-header {name} {value}"), cond),
        (Class::Single, Kind::Proxy) => {
            let absent = Cond::of(Atom::new(&format!("res.fhdr({name}) -m found"), []).not());
            (format!("set-header {name} {value}"), cond.and(&absent).unwrap_or(cond))
        }
        (Class::Rest | Class::Cache, Kind::Proxy) => (format!("add-header {name} {value}"), cond),
        _ => (format!("set-header {name} {value}"), cond),
    }
}

/// The operations as rules on a finished answer. `owned`: fields that some routes write themselves.
fn rules(ops: &[HeadOp], kind: Kind, owned: &[String]) -> Vec<Rule> {
    let mut out = Vec::new();
    let mut push = |op: &HeadOp, text: String, cond: Cond| out.push(Rule { text, cond, changes: Deps::new(), spot: op.spot.clone() });
    let mut names: Vec<String> = Vec::new();
    for op in ops.iter().filter(|op| !op.deferred) {
        let name = op.name.to_ascii_lowercase();
        if !names.contains(&name) {
            names.push(name);
        }
    }
    for name in names {
        let these: Vec<&HeadOp> = ops.iter().filter(|op| !op.deferred && op.name.eq_ignore_ascii_case(&name)).collect();
        let own = own_var(&name);
        let free = |cond: Cond| if owned.contains(&own) { cond.and(&Cond::of(Atom::is_set(&own).not())).unwrap_or(cond) } else { cond };
        let value = |op: &HeadOp| if let Op::Set(value) | Op::Add(value) = &op.op { value.word() } else { String::new() };
        if let Some(all) = settled(&these) {
            for (op, cond) in all {
                let (rule, cond) = rule_at_once(op, &value(op), free(cond), kind);
                push(op, rule, cond);
            }
            continue;
        }
        // One after another into a variable, and what is in it at the end is the value.
        let var = format!("txn.h{}_{}", these[0].block, ident(&name));
        for op in &these {
            match &op.op {
                Op::Set(value) => push(op, format!("set-var-fmt({var}) {}", value.word()), op.cond.clone()),
                _ => push(op, format!("add-header {} {}", op.name, value(op)), free(op.cond.clone())),
            }
        }
        if let Some(op) = these.iter().rfind(|op| matches!(op.op, Op::Set(_))) {
            let (rule, cond) = rule_at_once(op, &format!("%[var({var})]"), free(Cond::of(Atom::is_set(&var))), kind);
            push(op, rule, cond);
        }
    }
    // Those that wait: the first directive writes last. A block keeps its own order.
    let mut blocks: Vec<Vec<&HeadOp>> = Vec::new();
    for op in ops.iter().filter(|op| op.deferred) {
        match blocks.last_mut().filter(|b| b.last().is_some_and(|l| l.block == op.block)) {
            Some(block) => block.push(op),
            None => blocks.push(vec![op]),
        }
    }
    for op in blocks.into_iter().rev().flatten() {
        let name = &op.name;
        match &op.op {
            Op::Set(value) => push(op, format!("set-header {name} {}", value.word()), op.cond.clone()),
            Op::Add(value) => push(op, format!("add-header {name} {}", value.word()), op.cond.clone()),
            Op::Delete => push(op, deletion(name).unwrap_or_else(|| format!("del-header {name}")), op.cond.clone()),
            Op::Replace(rest) => push(op, format!("replace-header {name} {rest}"), op.cond.clone()),
            Op::Default(value) => {
                let absent = Cond::of(Atom::new(&format!("res.fhdr({name}) -m found"), []).not());
                push(op, format!("set-header {name} {}", value.word()), op.cond.and(&absent).unwrap_or(absent));
            }
        }
    }
    out
}

/// `2xx`, `404`, as the ranges of an ACL.
pub fn status_range(code: &str) -> Option<String> {
    if let Some(kind) = code.strip_suffix("xx").and_then(|k| k.parse::<u16>().ok()).filter(|k| (1..=5).contains(k)) {
        return Some(format!("{kind}00:{kind}99"));
    }
    code.parse::<u16>().ok().filter(|c| (100..=599).contains(c)).map(|c| c.to_string())
}

/// A piece of the text that takes the place of a match.
#[derive(Debug, Clone, PartialEq)]
pub enum Part {
    Text(String),
    Group(usize),
}

/// The text with `$1`, `${1}` and `${name}` as numbers of groups. `before`: how many others stand before that of
/// the whole match, which is number 0 by itself.
pub fn with_groups(text: &str, re: &regex::Regex, before: usize) -> Vec<Part> {
    let mut out = Vec::new();
    let mut plain = String::new();
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let after = &rest[c.len_utf8()..];
        if c == '$' {
            if let Some(more) = after.strip_prefix('$') {
                plain.push('$');
                rest = more;
                continue;
            }
            let (name, left) = match after.strip_prefix('{').and_then(|r| r.split_once('}')) {
                Some((name, left)) => (name, left),
                None => after.split_at(after.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(after.len())),
            };
            if !name.is_empty() {
                let number = name.parse::<usize>().ok().or_else(|| re.capture_names().position(|n| n == Some(name)));
                // (A group that is not there is an empty text.)
                if let Some(n) = number.filter(|n| *n < re.captures_len()) {
                    if !plain.is_empty() {
                        out.push(Part::Text(std::mem::take(&mut plain)));
                    }
                    out.push(Part::Group(n + before));
                }
                rest = left;
                continue;
            }
        }
        plain.push(c);
        rest = after;
    }
    if !plain.is_empty() {
        out.push(Part::Text(plain));
    }
    out
}
