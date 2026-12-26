//! Matchers as they are written: `*`, `/path`, and `@name` in its three forms.

use std::collections::HashMap;
use std::rc::Rc;

use uniproxy_import_base::diag::Diags;

use crate::cel::{self, Expr};
use crate::tree::{Spot, Stmt, Word};

/// The conditions of one matcher: all of them must hold. Those of one kind are one part.
#[derive(Debug, Clone, PartialEq)]
pub struct Set {
    /// The name of `@name`, without the sign.
    pub name: Option<String>,
    pub parts: Vec<Part>,
    pub spot: Spot,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Part {
    /// Any of them.
    Path(Vec<String>),
    Host(Vec<String>),
    Method(Vec<String>),
    RemoteIp(Vec<String>),
    ClientIp(Vec<String>),
    /// A field and the values of which it has one. No value: it is there. `None` in the place of the list: it
    /// is not there.
    Header(String, Option<Vec<String>>),
    /// The same for a parameter. An empty name: there is no query at all.
    Query(String, Vec<String>),
    /// A name, what is looked at, and the expression.
    Regexp(Option<String>, Looked, String),
    Vars(String, Vec<String>),
    Protocol(String),
    File(FileTest),
    Not(Vec<Set>),
    Expression(Expr),
}

/// What a regular expression looks at.
#[derive(Debug, Clone, PartialEq)]
pub enum Looked {
    Path,
    Header(String),
    Var(String),
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct FileTest {
    pub root: Option<String>,
    pub names: Vec<String>,
    pub policy: Option<String>,
}

impl Set {
    pub fn of_path(pattern: &str, spot: &Spot) -> Set {
        Set { name: None, parts: vec![Part::Path(vec![pattern.to_owned()])], spot: spot.clone() }
    }

    /// The pattern of a matcher that has just one path, by whose length Caddy sorts.
    pub fn single_path(&self) -> Option<&str> {
        self.parts.iter().find_map(|p| match p {
            Part::Path(all) if all.len() == 1 => Some(all[0].as_str()).filter(|p| !p.is_empty()),
            _ => None,
        })
    }

    /// The test of files, if there is nothing else.
    pub fn only_file(&self) -> Option<&FileTest> {
        match self.parts.as_slice() {
            [Part::File(test)] => Some(test),
            _ => None,
        }
    }
}

/// The matchers that a line may name.
pub type Named = HashMap<String, Rc<Set>>;

/// `@name ...` lines of a block, on top of those around it.
pub fn definitions(block: &[Stmt], around: &Named, diags: &mut Diags) -> Named {
    let mut all = around.clone();
    let mut here: Vec<&str> = Vec::new();
    for stmt in block {
        let Some(name) = stmt.name().strip_prefix('@') else { continue };
        if here.contains(&name) {
            stmt.spot.error(diags, format!("матчер @{name} уже есть"));
            continue;
        }
        here.push(name);
        if let Some(set) = definition(name, stmt, diags) {
            all.insert(name.to_owned(), Rc::new(set));
        }
    }
    all
}

fn definition(name: &str, stmt: &Stmt, diags: &mut Diags) -> Option<Set> {
    let rest = &stmt.words[1..];
    let mut set = Set { name: Some(name.to_owned()), parts: Vec::new(), spot: stmt.spot.clone() };
    match (rest, &stmt.block) {
        // An expression alone, in quotes of one kind or the other.
        ([only], None) if !only.plain => set.parts.push(Part::Expression(expression(&only.text, &stmt.spot, diags)?)),
        ([], Some(block)) => {
            for line in block {
                part(line, &line.words, &mut set.parts, diags)?;
            }
        }
        ([], None) => {
            stmt.spot.error(diags, format!("матчер @{name} пуст"));
            return None;
        }
        (words, _) => part(stmt, words, &mut set.parts, diags)?,
    }
    Some(set)
}

fn expression(text: &str, spot: &Spot, diags: &mut Diags) -> Option<Expr> {
    match cel::parse(text) {
        Ok(expr) => Some(expr),
        Err(why) => {
            spot.error(diags, format!("expression: {why}. Переносятся сравнения, &&, ||, ! и матчеры-функции, напишите условие матчерами"));
            None
        }
    }
}

/// One condition: `words` begin with its kind; its block, if it has one, is that of `line`.
fn part(line: &Stmt, words: &[Word], parts: &mut Vec<Part>, diags: &mut Diags) -> Option<()> {
    let kind = words.first().map_or("", |w| w.text.as_str());
    let args: Vec<String> = words.iter().skip(1).map(|w| w.text.clone()).collect();
    let spot = &line.spot;
    let mut fail = |text: String| {
        spot.error(diags, text);
        None
    };
    if args.is_empty() && !matches!(kind, "file" | "not" | "tls") {
        return fail(format!("матчер {kind}: нет значений"));
    }
    if line.block.is_some() && !matches!(kind, "file" | "not") {
        return fail(format!("матчер {kind}: блока у него нет"));
    }
    match kind {
        "path" => add(parts, args, |p| if let Part::Path(all) = p { Some(all) } else { None }, Part::Path),
        "host" => add(parts, args, |p| if let Part::Host(all) = p { Some(all) } else { None }, Part::Host),
        "method" => {
            let args = args.iter().map(|m| m.to_ascii_uppercase()).collect();
            add(parts, args, |p| if let Part::Method(all) = p { Some(all) } else { None }, Part::Method);
        }
        "remote_ip" | "client_ip" => {
            if args.iter().any(|a| a == "forwarded") {
                return fail("remote_ip forwarded: этого в Caddy больше нет, пишите client_ip и trusted_proxies".into());
            }
            if kind == "remote_ip" {
                add(parts, args, |p| if let Part::RemoteIp(all) = p { Some(all) } else { None }, Part::RemoteIp);
            } else {
                add(parts, args, |p| if let Part::ClientIp(all) = p { Some(all) } else { None }, Part::ClientIp);
            }
        }
        "header" => {
            if let [name] = args.as_slice()
                && let Some(name) = name.strip_prefix('!')
            {
                parts.push(Part::Header(name.to_owned(), None));
                return Some(());
            }
            let [name, values @ ..] = args.as_slice() else { return Some(()) };
            if values.len() > 1 {
                return fail("header: одно поле и одно значение".into());
            }
            let known = parts.iter_mut().find_map(|p| match p {
                Part::Header(n, Some(all)) if n.eq_ignore_ascii_case(name) => Some(all),
                _ => None,
            });
            match (known, values) {
                (Some(all), [value]) if !all.is_empty() => all.push(value.clone()),
                // (Any value will do.)
                (Some(all), _) => all.clear(),
                (None, values) => parts.push(Part::Header(name.clone(), Some(values.to_vec()))),
            }
        }
        "query" => {
            for arg in &args {
                if arg.is_empty() {
                    parts.push(Part::Query(String::new(), Vec::new()));
                    continue;
                }
                let Some((name, value)) = arg.split_once('=') else {
                    return fail(format!("query: нужно имя=значение, а не \"{arg}\""));
                };
                let known = parts.iter_mut().find_map(|p| match p {
                    Part::Query(n, all) if n == name && !name.is_empty() => Some(all),
                    _ => None,
                });
                match known {
                    Some(all) => all.push(value.to_owned()),
                    None => parts.push(Part::Query(name.to_owned(), vec![value.to_owned()])),
                }
            }
        }
        "path_regexp" => match args.as_slice() {
            [re] => parts.push(Part::Regexp(None, Looked::Path, re.clone())),
            [name, re] => parts.push(Part::Regexp(Some(name.clone()), Looked::Path, re.clone())),
            _ => return fail("path_regexp: имя, если нужно, и выражение".into()),
        },
        "header_regexp" | "vars_regexp" => {
            let looked = |what: &String| if kind == "header_regexp" { Looked::Header(what.clone()) } else { Looked::Var(what.clone()) };
            match args.as_slice() {
                [what, re] => parts.push(Part::Regexp(None, looked(what), re.clone())),
                [name, what, re] => parts.push(Part::Regexp(Some(name.clone()), looked(what), re.clone())),
                _ => return fail(format!("{kind}: имя, если нужно, поле и выражение")),
            }
        }
        "vars" => match args.split_first() {
            Some((name, values)) if !values.is_empty() => parts.push(Part::Vars(name.clone(), values.to_vec())),
            _ => return fail("vars: имя и значения".into()),
        },
        "protocol" => match args.as_slice() {
            [one] => parts.push(Part::Protocol(one.to_ascii_lowercase())),
            _ => return fail("protocol: одно значение".into()),
        },
        "tls" if args.is_empty() => parts.push(Part::Protocol("https".into())),
        "expression" => {
            let text = args.join(" ");
            parts.push(Part::Expression(expression(&text, spot, diags)?));
        }
        "file" => parts.push(Part::File(file(line, args, diags)?)),
        "not" => {
            let mut set = Set { name: None, parts: Vec::new(), spot: spot.clone() };
            match (&words[1..], &line.block) {
                ([], Some(block)) => {
                    for line in block {
                        part(line, &line.words, &mut set.parts, diags)?;
                    }
                }
                ([], None) => return fail("not: нужен матчер".into()),
                (rest, _) => part(line, rest, &mut set.parts, diags)?,
            }
            parts.push(Part::Not(vec![set]));
        }
        other => return fail(format!("матчер \"{other}\" не переносится: такого нет в Caddy без плагинов или в этом импорте")),
    }
    Some(())
}

/// Conditions of one kind are one, any of whose values will do.
fn add(parts: &mut Vec<Part>, args: Vec<String>, known: impl Fn(&mut Part) -> Option<&mut Vec<String>>, new: fn(Vec<String>) -> Part) {
    match parts.iter_mut().find_map(known) {
        Some(all) => all.extend(args),
        None => parts.push(new(args)),
    }
}

fn file(line: &Stmt, args: Vec<String>, diags: &mut Diags) -> Option<FileTest> {
    let mut test = FileTest { names: args, ..FileTest::default() };
    for sub in line.body() {
        match (sub.name(), sub.args().as_slice()) {
            ("root", [root]) => test.root = Some((*root).to_owned()),
            ("try_files", names) if !names.is_empty() => test.names.extend(names.iter().map(|n| (*n).to_owned())),
            ("try_policy", [policy]) => test.policy = Some((*policy).to_owned()),
            (name, _) => {
                sub.spot.error(diags, format!("file: \"{name}\" не переносится"));
                return None;
            }
        }
    }
    Some(test)
}
