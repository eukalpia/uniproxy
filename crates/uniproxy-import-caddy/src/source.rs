//! The Caddyfile as Caddy reads it: with the environment, the snippets and the files that it imports in their
//! places. What is left is the global options, the named routes and the sites.

use std::collections::{BTreeSet, HashMap};
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use uniproxy_import_base::diag::Diags;

use crate::lexer::{self, Bad, FromEnv, Value};
use crate::tree::{self, Spot, Stmt, Word};

/// Where the importer runs: the environment and the files that a Caddyfile names. The library touches nothing
/// else.
pub trait Place {
    fn env(&self, name: &str) -> Option<String>;
    fn read(&self, path: &Path) -> io::Result<String>;
    /// The names in a directory.
    fn list(&self, dir: &Path) -> io::Result<Vec<String>>;
}

/// No environment and no files.
pub struct Nowhere;

impl Place for Nowhere {
    fn env(&self, _: &str) -> Option<String> {
        None
    }

    fn read(&self, _: &Path) -> io::Result<String> {
        Err(io::Error::other("файлы здесь не читаются"))
    }

    fn list(&self, _: &Path) -> io::Result<Vec<String>> {
        Err(io::Error::other("файлы здесь не читаются"))
    }
}

/// This machine, with relative names below `dir`.
pub struct Here {
    pub dir: PathBuf,
}

impl Place for Here {
    fn env(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }

    fn read(&self, path: &Path) -> io::Result<String> {
        uniproxy_import_base::read_file::text(&self.dir.join(path))
    }

    fn list(&self, dir: &Path) -> io::Result<Vec<String>> {
        let names = std::fs::read_dir(self.dir.join(dir))?.map(|entry| entry.map(|e| e.file_name().to_string_lossy().into_owned()));
        let mut names = names.collect::<io::Result<Vec<_>>>()?;
        names.sort();
        Ok(names)
    }
}

/// Whether the tokens of DNS providers or the keys of accounts stand in `stmt`, which is in a block of `parent`: the
/// global options have no name. `None`: the lines are yet to be put in their places.
fn has_secrets(stmt: &Stmt, parent: Option<&str>) -> bool {
    matches!(stmt.name(), "dns" | "acme_dns" | "eab" | "acme_eab") && parent.is_none_or(|name| matches!(name, "" | "tls" | "issuer" | "cert_issuer"))
}

/// What the blocks of a file are in.
const FILE: Option<&str> = Some("Caddyfile");

pub fn not_set(name: &str) -> String {
    format!("переменная {name} не задана: Caddy поставил бы здесь пустую строку. Задайте её для импорта")
}

pub fn copied(name: &str) -> String {
    format!("значение {{${name}}} взято из окружения импорта и записано в YAML как есть: если на сервере оно другое, импортируйте там")
}

/// Imports in imports.
const DEEPEST: usize = 24;

/// The most lines that a file may have with all of its imports: a snippet may import another one twice.
pub const MOST: usize = 20_000;

/// The most files that are read.
const FILES: usize = 1_000;

/// A Caddyfile without its imports.
#[derive(Debug, Default)]
pub struct Source {
    pub options: Vec<Stmt>,
    /// `&(name) { ... }`.
    pub named_routes: HashMap<String, Stmt>,
    pub sites: Vec<Stmt>,
}

pub fn read(src: &str, place: &dyn Place, diags: &mut Diags) -> Option<Source> {
    let mut reader = Reader { place, diags, snippets: HashMap::new(), told: BTreeSet::new(), lines: 0, files: 0 };
    let all = reader.file(src, None)?;
    let mut out = Source::default();
    let mut first = true;
    let all = reader.expand(all, &Scope { dir: PathBuf::new(), depth: 0, args: None }, true)?;
    reader.missing(&all, FILE);
    reader.used(&all, FILE);
    let mut rest = all.into_iter();
    while let Some(stmt) = rest.next() {
        let name = stmt.name().to_owned();
        if stmt.words.is_empty() {
            if !first {
                stmt.spot.error(reader.diags, "глобальные настройки { ... } стоят первыми в файле");
                return None;
            }
            out.options = stmt.block.unwrap_or_default();
        } else if let Some(route) = name.strip_prefix("&(").and_then(|n| n.strip_suffix(')')) {
            if out.named_routes.contains_key(route) {
                stmt.spot.error(reader.diags, format!("маршрут &({route}) уже есть"));
            }
            out.named_routes.insert(route.to_owned(), stmt);
        } else if stmt.block.is_some() {
            out.sites.push(stmt);
        } else if first || out.sites.is_empty() {
            // A file of one site needs no braces: its first line has the addresses.
            out.sites.push(Stmt { block: Some(rest.by_ref().collect()), ..stmt });
        } else {
            stmt.spot.error(reader.diags, format!("после адреса \"{name}\" нужен блок {{ ... }}"));
            return None;
        }
        first = false;
    }
    Some(out)
}

struct Reader<'a> {
    place: &'a dyn Place,
    diags: &'a mut Diags,
    snippets: HashMap<String, Rc<Vec<Stmt>>>,
    /// The variables that have been told of.
    told: BTreeSet<Rc<str>>,
    lines: usize,
    files: usize,
}

/// What the lines that are being expanded stand in.
struct Scope<'a> {
    /// The directory of their file, for the names of other files.
    dir: PathBuf,
    depth: usize,
    /// Those of the `import` that has brought them.
    args: Option<Args<'a>>,
}

#[derive(Clone, Copy)]
struct Args<'a> {
    words: &'a [Word],
    block: Option<&'a [Stmt]>,
    spot: &'a Spot,
}

impl Args<'_> {
    /// The line that has the argument in the file: that of the first `import` that it goes through.
    fn origin(&self, word: &Word) -> Option<Spot> {
        word.given.clone().or_else(|| Some(self.spot.clone()))
    }
}

impl Reader<'_> {
    /// The lines of a file; `from` is the line that has imported it, and its name.
    fn file(&mut self, src: &str, from: Option<(&Spot, &str)>) -> Option<Vec<Stmt>> {
        let at = |line: usize| match from {
            None => Spot { line, inner: None },
            Some((spot, name)) => Spot { line: spot.line, inner: Some(format!("{name}:{line}").into()) },
        };
        let place = self.place;
        let text = lexer::substitute(src, |name, default| match (place.env(name), default) {
            // (Caddy takes the default for an empty one as well.)
            (Some(value), _) if !value.is_empty() || default.is_none() => Value::Set(value),
            (_, Some(default)) => Value::Default(default.to_owned()),
            _ => Value::Missing,
        });
        let built = text.and_then(|text| lexer::tokens(&text)).and_then(|tokens| tree::build(tokens, &at));
        match built {
            Ok(all) => {
                self.missing(&all, None);
                Some(all)
            }
            Err(Bad(line, text)) => {
                at(line).error(self.diags, text);
                None
            }
        }
    }

    /// Tells of the variables that nobody has set. A secret need not be set here: only its name goes on. What is
    /// given to a snippet may be one, which shows when it has its place.
    fn missing(&mut self, all: &[Stmt], parent: Option<&str>) {
        for stmt in all.iter().filter(|s| !has_secrets(s, parent)) {
            let given = if stmt.name() == "import" { 2 } else { stmt.words.len() };
            for word in stmt.words.iter().take(given) {
                word.env.missing.iter().for_each(|name| word.given.as_ref().unwrap_or(&stmt.spot).error(self.diags, not_set(name)));
            }
            self.missing(stmt.body(), parent.map(|_| stmt.name()));
        }
    }

    /// Tells once of each variable whose value goes into the configuration.
    fn used(&mut self, all: &[Stmt], parent: Option<&str>) {
        for stmt in all.iter().filter(|s| !has_secrets(s, parent)) {
            for word in &stmt.words {
                for name in word.env.names.iter().filter(|name| self.told.insert(Rc::clone(name))) {
                    word.given.as_ref().unwrap_or(&stmt.spot).warn(self.diags, copied(name));
                }
            }
            self.used(stmt.body(), Some(stmt.name()));
        }
    }

    /// The lines with what they import in the place of each `import`. `top`: they are those of a file, where
    /// snippets are defined.
    fn expand(&mut self, all: Vec<Stmt>, scope: &Scope<'_>, top: bool) -> Option<Vec<Stmt>> {
        let mut out = Vec::with_capacity(all.len());
        for stmt in all {
            self.lines += 1;
            if self.lines > MOST {
                stmt.spot.error(self.diags, format!("вместе с импортированным больше {MOST} строк"));
                return None;
            }
            let Some(stmt) = self.with_args(stmt, scope, &mut out)? else { continue };
            let snippet = stmt.name().strip_prefix('(').and_then(|n| n.strip_suffix(')')).filter(|_| stmt.words.len() == 1 && stmt.words[0].plain);
            if let Some(name) = snippet.map(str::to_owned) {
                if !top || stmt.block.is_none() {
                    stmt.spot.error(self.diags, format!("сниппет ({name}) пишется на верхнем уровне и с блоком"));
                    return None;
                }
                if self.snippets.insert(name.clone(), Rc::new(stmt.block.unwrap_or_default())).is_some() {
                    stmt.spot.error(self.diags, format!("сниппет ({name}) уже есть"));
                }
            } else if stmt.name() == "import" && stmt.words[0].plain {
                self.import(&stmt, scope, top, &mut out)?;
            } else {
                let Stmt { words, block, spot } = stmt;
                let block = match block {
                    Some(block) => Some(self.expand(block, scope, false)?),
                    None => None,
                };
                out.push(Stmt { words, block, spot });
            }
        }
        Some(out)
    }

    fn import(&mut self, stmt: &Stmt, scope: &Scope<'_>, top: bool, out: &mut Vec<Stmt>) -> Option<()> {
        let spot = &stmt.spot;
        let Some(what) = stmt.words.get(1) else {
            spot.error(self.diags, "import: нужно имя сниппета или файла");
            return None;
        };
        if scope.depth >= DEEPEST {
            spot.error(self.diags, format!("import: больше {DEEPEST} друг в друге, или сниппет вставляет сам себя"));
            return None;
        }
        // The block that goes with it is of this place, and has its words from here.
        let block = match &stmt.block {
            Some(block) => Some(self.expand(block.clone(), scope, false)?),
            None => None,
        };
        let args = Some(Args { words: &stmt.words[2..], block: block.as_deref(), spot });
        if let Some(lines) = self.snippets.get(&what.text).cloned() {
            let inner = Scope { dir: scope.dir.clone(), depth: scope.depth + 1, args };
            out.extend(self.expand(lines.as_ref().clone(), &inner, top)?);
            return Some(());
        }
        for path in self.found(&what.text, &scope.dir, spot)? {
            let name = path.display().to_string();
            self.files += 1;
            if self.files > FILES {
                spot.error(self.diags, format!("import: больше {FILES} файлов"));
                return None;
            }
            let text = match self.place.read(&path) {
                Ok(text) => text,
                Err(e) => {
                    spot.error(self.diags, format!("import: нет сниппета ({}), и файл {name} не читается: {e}", what.text));
                    return None;
                }
            };
            let place = match &spot.inner {
                Some(inner) => format!("{inner}: {name}"),
                None => name,
            };
            let lines = self.file(&text, Some((spot, &place)))?;
            let inner = Scope { dir: path.parent().map(Path::to_owned).unwrap_or_default(), depth: scope.depth + 1, args };
            out.extend(self.expand(lines, &inner, top)?);
        }
        Some(())
    }

    /// The files that a name with `*`, `?` or `[...]` in its last parts stands for.
    fn found(&mut self, name: &str, dir: &Path, spot: &Spot) -> Option<Vec<PathBuf>> {
        let is_glob = |part: &str| part.contains(['*', '?', '[']);
        if !is_glob(name) {
            return Some(vec![dir.join(name)]);
        }
        let mut found = vec![if name.starts_with('/') { PathBuf::from("/") } else { dir.to_owned() }];
        for part in name.split('/').filter(|part| !part.is_empty()) {
            if !is_glob(part) {
                found.iter_mut().for_each(|path| path.push(part));
                continue;
            }
            let Some(re) = crate::glob::regex(part, false) else {
                spot.error(self.diags, format!("import: шаблон \"{name}\" не разбирается"));
                return None;
            };
            let mut next = Vec::new();
            for path in found {
                // (A directory that is not there has nothing that matches.)
                for entry in self.place.list(&path).unwrap_or_default() {
                    // Files with a dot in front are for a pattern that has one.
                    if re.is_match(&entry) && (part.starts_with('.') || !entry.starts_with('.')) {
                        next.push(path.join(entry));
                    }
                }
            }
            found = next;
            found.truncate(FILES + 1);
        }
        if found.is_empty() {
            spot.warn(self.diags, format!("import {name}: таких файлов здесь нет, и ничего не вставлено (как и в Caddy)"));
        }
        Some(found)
    }

    /// The line with the arguments of its `import` in it. `Some(None)`: it was `{block}`, and `out` has that.
    fn with_args(&mut self, mut stmt: Stmt, scope: &Scope<'_>, out: &mut Vec<Stmt>) -> Option<Option<Stmt>> {
        let Some(args) = scope.args else {
            if stmt.words.iter().any(|w| ["{args[", "{args.", "{block}", "{blocks."].iter().any(|p| w.text.contains(p))) {
                stmt.spot.error(self.diags, "{args[…]} и {block} бывают только в том, что вставляет import");
                return None;
            }
            return Some(Some(stmt));
        };
        if let [only] = stmt.words.as_slice()
            && stmt.block.is_none()
            && only.plain
        {
            let named = |name: &str| args.block.unwrap_or_default().iter().find(|s| s.name() == name).map(|s| s.body().to_vec());
            let lines = match only.text.strip_prefix("{blocks.").and_then(|n| n.strip_suffix('}')) {
                Some(name) => Some(named(name).unwrap_or_default()),
                None => (only.text == "{block}").then(|| args.block.unwrap_or_default().to_vec()),
            };
            if let Some(lines) = lines {
                self.lines += lines.iter().map(size).sum::<usize>();
                out.extend(lines);
                return Some(None);
            }
        }
        let mut words = Vec::with_capacity(stmt.words.len());
        for word in stmt.words {
            if let Some(range) = whole_range(&word.text, args.words.len()) {
                words.extend(args.words[range].iter().map(|w| Word { given: args.origin(w), ..w.clone() }));
                continue;
            }
            match filled(&word.text, args.words) {
                Ok((text, parts)) => {
                    let given = parts.first().map_or(word.given, |part| args.origin(part));
                    let env = match parts.as_slice() {
                        [] => word.env,
                        // The argument and nothing else is what it was.
                        [only] if word.text.starts_with('{') && word.text.find('}') == Some(word.text.len() - 1) => only.env.clone(),
                        parts => {
                            let all = |of: fn(&FromEnv) -> &Vec<Rc<str>>| of(&word.env).iter().chain(parts.iter().flat_map(|p| of(&p.env))).cloned().collect();
                            FromEnv { names: all(|e| &e.names), missing: all(|e| &e.missing), whole: false }
                        }
                    };
                    words.push(Word { text, plain: word.plain, env, given });
                }
                Err(index) => {
                    stmt.spot.error(self.diags, format!("{{args[{index}]}}: у import нет такого аргумента"));
                    return None;
                }
            }
        }
        stmt.words = words;
        Some(Some(stmt))
    }
}

fn size(stmt: &Stmt) -> usize {
    1 + stmt.body().iter().map(size).sum::<usize>()
}

/// `{args[:]}`, `{args[1:]}`, `{args[:2]}`, `{args[1:3]}`: the arguments from one to before the other.
fn whole_range(text: &str, count: usize) -> Option<std::ops::Range<usize>> {
    let (from, to) = text.strip_prefix("{args[")?.strip_suffix("]}")?.split_once(':')?;
    let number = |text: &str, none: usize| if text.is_empty() { Some(none) } else { text.parse().ok() };
    let (from, to) = (number(from, 0)?, number(to, count)?);
    let to = to.min(count);
    Some(from.min(to)..to)
}

/// The text with `{args[0]}`, and `{args.0}` as it was once written, replaced, and the arguments that it has. One
/// that is not there is the error.
fn filled<'a>(text: &str, args: &'a [Word]) -> Result<(String, Vec<&'a Word>), String> {
    let (mut out, mut parts) = (String::new(), Vec::new());
    let mut rest = text;
    while let Some(at) = rest.find("{args") {
        let (before, found) = rest.split_at(at);
        out.push_str(before);
        let inner = found.strip_prefix("{args[").map(|r| (r, "]}")).or_else(|| found.strip_prefix("{args.").map(|r| (r, "}")));
        let parsed = inner.and_then(|(r, close)| r.split_once(close));
        match parsed {
            Some((index, after)) if index.bytes().all(|b| b.is_ascii_digit()) && !index.is_empty() => {
                let arg = index.parse::<usize>().ok().and_then(|i| args.get(i)).ok_or_else(|| index.to_owned())?;
                out.push_str(&arg.text);
                parts.push(arg);
                rest = after;
            }
            _ => {
                out.push_str("{args");
                rest = &found["{args".len()..];
            }
        }
    }
    out.push_str(rest);
    Ok((out, parts))
}
