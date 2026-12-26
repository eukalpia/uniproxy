//! `snippets`: parts of a configuration that are written once and used in several places (`import` of Caddy),
//! with arguments. This happens to the tree of nodes, before anybody knows what the keys mean: what comes out is
//! what somebody would have written out by hand, and every node keeps the place where it stands in the file.
//!
//! Nothing is hidden: a key that is in the block and in a snippet as well is an error, unless both are lists,
//! which then follow each other.

use std::collections::{HashMap, HashSet};

use crate::error::{Diags, Pos, first_at};
use crate::syntax::{Entry, Kind, MAX_NODES, Node};

/// The key that uses a snippet.
const IMPORT: &str = "import";
/// Snippets that use others, which use others.
const DEEPEST: usize = 8;
/// Bytes of text that snippets may become, all together: several times the longest file, and more than so many nodes
/// have in any configuration that somebody means.
const MAX_TEXT: usize = 64 * 1024 * 1024;

/// Puts the snippets of `root` into their places. Without the key `snippets` nothing is looked at.
pub(crate) fn expand(mut root: Node, d: &mut Diags) -> Node {
    let Kind::Map(entries) = &mut root.kind else { return root };
    let Some(at) = entries.iter().position(|e| e.key == "snippets") else { return root };
    let defined = entries.remove(at).value;
    let Kind::Map(defined) = &defined.kind else {
        d.err(defined.pos, "snippets: ожидался блок вида имя: содержимое", None);
        return root;
    };
    let mut known = HashMap::new();
    for e in defined {
        if !is_name(&e.key) {
            d.err(e.key_pos, format!("неверное имя \"{}\"", e.key), Some("допустимы буквы, цифры, _ и -".into()));
        }
        if !matches!(e.value.kind, Kind::Map(_) | Kind::Seq(_)) {
            d.err(e.value.pos, format!("snippet \"{}\": ожидался блок или список", e.key), None);
        }
        known.insert(e.key.as_str(), &e.value);
    }
    Expander { d, known, nodes: MAX_NODES, text: MAX_TEXT, active: Vec::new() }.walk(root)
}

fn is_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

struct Expander<'a, 'd> {
    d: &'d mut Diags,
    known: HashMap<&'a str, &'a Node>,
    /// Nodes and bytes of text that may still be made: a few lines could stand for millions. None at all once that was
    /// too few.
    nodes: usize,
    text: usize,
    /// The snippets that are being put in now, one in the other.
    active: Vec<&'a str>,
}

/// What stands behind `import`: the name of a snippet, and its arguments.
struct Use<'n> {
    name: &'n str,
    pos: Pos,
    args: &'n [Entry],
}

impl<'a> Expander<'a, '_> {
    fn walk(&mut self, node: Node) -> Node {
        let Node { pos, kind, had_invalid_keys } = node;
        let kind = match kind {
            Kind::Map(entries) => Kind::Map(self.map(entries)),
            Kind::Seq(items) => Kind::Seq(self.list(items)),
            other => other,
        };
        Node { pos, kind, had_invalid_keys }
    }

    fn map(&mut self, mut entries: Vec<Entry>) -> Vec<Entry> {
        let mut out = Vec::with_capacity(entries.len());
        if let Some(at) = entries.iter().position(|e| e.key == IMPORT) {
            let import = entries.remove(at);
            let bodies = self.bodies(&import.value);
            self.merge(bodies, &mut out);
        }
        for Entry { key, key_pos, value } in entries {
            let value = self.walk(value);
            self.add(&mut out, Entry { key, key_pos, value }, None);
        }
        out
    }

    /// Puts blocks into one.
    fn merge(&mut self, bodies: Vec<(Node, &'a str, Pos)>, out: &mut Vec<Entry>) {
        for (body, name, pos) in bodies {
            match body.kind {
                Kind::Map(more) => more.into_iter().for_each(|e| self.add(out, e, Some(name))),
                _ => self.d.err(pos, format!("snippet \"{name}\" — список, а здесь блок"), Some("список вставляется отдельным элементом списка: - import: имя".into())),
            }
        }
    }

    fn list(&mut self, items: Vec<Node>) -> Vec<Node> {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let import = match &item.kind {
                Kind::Map(entries) if entries.len() == 1 && entries[0].key == IMPORT => &entries[0].value,
                _ => {
                    let item = self.walk(item);
                    out.push(item);
                    continue;
                }
            };
            let bodies = self.bodies(import);
            if bodies.iter().all(|(body, ..)| matches!(body.kind, Kind::Seq(_))) {
                out.extend(bodies.into_iter().flat_map(|(body, ..)| if let Kind::Seq(items) = body.kind { items } else { Vec::new() }));
            } else {
                let mut entries = Vec::new();
                self.merge(bodies, &mut entries);
                out.push(Node { pos: item.pos, kind: Kind::Map(entries), had_invalid_keys: item.had_invalid_keys });
            }
        }
        out
    }

    /// Adds an entry to a block: `from` this snippet, or its own.
    fn add(&mut self, out: &mut Vec<Entry>, new: Entry, from: Option<&str>) {
        let Some(old) = out.iter_mut().find(|e| e.key == new.key) else { return out.push(new) };
        match (&mut old.value.kind, new.value.kind) {
            (Kind::Seq(first), Kind::Seq(more)) => first.extend(more),
            (Kind::Invalid, _) | (_, Kind::Invalid) => {}
            _ => {
                let what = from.map_or_else(|| "и здесь, и в import".to_owned(), |name| format!("дважды в import, второй раз из \"{name}\""));
                self.d.err(new.key_pos, format!("ключ \"{}\" задан {what}", new.key), Some(format!("{}; вместе бывают только списки, а разное задают аргументы ${{имя}}", first_at(old.key_pos))));
            }
        }
    }

    /// The snippets that `node` names, with their arguments in them.
    fn bodies(&mut self, node: &Node) -> Vec<(Node, &'a str, Pos)> {
        let mut uses = Vec::new();
        self.uses(node, &mut uses);
        uses.into_iter().filter_map(|used| self.body(used)).collect()
    }

    /// `name`, `{ name: { argument: value } }`, or a list of them.
    fn uses<'n>(&mut self, node: &'n Node, out: &mut Vec<Use<'n>>) {
        match &node.kind {
            Kind::Scalar { text, .. } => out.push(Use { name: text, pos: node.pos, args: &[] }),
            Kind::Map(entries) => {
                for e in entries {
                    match &e.value.kind {
                        Kind::Map(args) => out.push(Use { name: &e.key, pos: e.key_pos, args }),
                        Kind::Invalid => {}
                        _ => self.d.err(e.value.pos, format!("import: ожидались аргументы для \"{}\"", e.key), Some(format!("import: {{ {}: {{ имя: значение }} }}", e.key))),
                    }
                }
            }
            Kind::Seq(items) if !items.iter().any(|i| matches!(i.kind, Kind::Seq(_))) => items.iter().for_each(|item| self.uses(item, out)),
            Kind::Invalid => {}
            _ => self.d.err(node.pos, "import: ожидалось имя из snippets, или { имя: { аргумент: значение } }", None),
        }
    }

    fn body(&mut self, used: Use<'_>) -> Option<(Node, &'a str, Pos)> {
        let Some((&name, &body)) = self.known.get_key_value(used.name) else {
            self.d.err(used.pos, format!("import: в snippets нет \"{}\"", used.name), None);
            return None;
        };
        if self.active.contains(&name) || self.active.len() >= DEEPEST {
            self.d.err(used.pos, format!("import: \"{name}\" вставляет сам себя, или вложенность больше {DEEPEST}"), None);
            return None;
        }
        let mut asked = HashSet::new();
        let copy = self.copy(body, &used, &mut asked);
        for unknown in used.args.iter().filter(|a| !asked.contains(a.key.as_str())) {
            self.d.err(unknown.key_pos, format!("в snippet \"{name}\" нет ${{{}}}", unknown.key), None);
        }
        self.active.push(name);
        let body = self.walk(copy?);
        self.active.pop();
        Some((body, name, used.pos))
    }

    /// Takes a node, or a text, from what may still be made. `None`: it is too much.
    fn spend(&mut self, nodes: usize, text: usize, at: Pos) -> Option<()> {
        let too_much = if nodes > self.nodes {
            format!("{MAX_NODES} узлов")
        } else if text > self.text {
            format!("{} МБ текста", MAX_TEXT >> 20)
        } else {
            (self.nodes, self.text) = (self.nodes - nodes, self.text - text);
            return Some(());
        };
        self.d.err(at, format!("import: в конфиге получилось больше {too_much}"), None);
        (self.nodes, self.text) = (0, 0);
        None
    }

    /// The same for a node: its keys, or its text.
    fn spend_on(&mut self, node: &Node, at: Pos) -> Option<()> {
        let text = match &node.kind {
            Kind::Null | Kind::Invalid | Kind::Seq(_) => 0,
            Kind::Scalar { text, .. } => text.len(),
            Kind::Map(entries) => entries.iter().map(|e| e.key.len()).sum(),
        };
        self.spend(1, text, at)
    }

    /// A copy of `node` with the arguments in their places. `None`: there is too much of it.
    fn copy(&mut self, node: &Node, used: &Use<'_>, asked: &mut HashSet<String>) -> Option<Node> {
        self.spend_on(node, used.pos)?;
        let kind = match &node.kind {
            Kind::Null => Kind::Null,
            Kind::Invalid => Kind::Invalid,
            Kind::Scalar { text, quoted } if !text.contains("${") => Kind::Scalar { text: text.clone(), quoted: *quoted },
            Kind::Scalar { text, quoted } => return self.filled(node, (text, *quoted), used, asked),
            Kind::Seq(items) => Kind::Seq(items.iter().map(|item| self.copy(item, used, asked)).collect::<Option<_>>()?),
            Kind::Map(entries) => {
                let mut all = Vec::with_capacity(entries.len());
                for e in entries {
                    if e.key.contains("${") {
                        self.d.err(e.key_pos, format!("в ключе \"{}\" аргументы не действуют", e.key), Some("${имя} ставится в значение".into()));
                    }
                    all.push(Entry { key: e.key.clone(), key_pos: e.key_pos, value: self.copy(&e.value, used, asked)? });
                }
                Kind::Map(all)
            }
        };
        Some(Node { pos: node.pos, kind, had_invalid_keys: node.had_invalid_keys })
    }

    /// A text with arguments in it: `${name}`, or `${name:default}`. One that is nothing else becomes the
    /// argument itself, which may be a number, a list or a block.
    fn filled(&mut self, node: &Node, (text, quoted): (&str, bool), used: &Use<'_>, asked: &mut HashSet<String>) -> Option<Node> {
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(at) = rest.find("${") {
            // (`$${` is `${`; and so that there may be a `$` before an argument, two of them are one there.)
            let before = rest[..at].trim_end_matches('$');
            let signs = at - before.len();
            out.push_str(before);
            out.push_str(&rest[before.len()..][..signs / 2]);
            if signs % 2 == 1 {
                out.push_str("${");
                rest = &rest[at + 2..];
                continue;
            }
            let Some((inner, after)) = rest[at + 2..].split_once('}') else {
                self.d.err(node.pos, "\"${\" без \"}\"", Some("чтобы написать ${ как есть: $${".into()));
                return Some(invalid(node));
            };
            let (name, default) = inner.split_once(':').map_or((inner, None), |(name, default)| (name, Some(default)));
            asked.insert(name.to_owned());
            let given = used.args.iter().find(|a| a.key == name).map(|a| &a.value);
            let alone = rest.len() == text.len() && at == 0 && after.is_empty();
            match (given, default) {
                (Some(value), _) if alone => return self.argument(value, used),
                (Some(Node { kind: Kind::Scalar { text, .. }, .. }), _) => {
                    self.spend(0, text.len(), used.pos)?;
                    out.push_str(text);
                }
                (Some(Node { kind: Kind::Invalid, .. }), _) => return Some(invalid(node)),
                (Some(value), _) => {
                    self.d.err(value.pos, format!("аргумент \"{name}\" стоит внутри текста: нужна строка или число"), None);
                    return Some(invalid(node));
                }
                (None, Some(default)) if alone => {
                    return Some(Node { pos: node.pos, kind: Kind::Scalar { text: default.to_owned(), quoted: default.is_empty() }, had_invalid_keys: false });
                }
                (None, Some(default)) => out.push_str(default),
                (None, None) => {
                    self.d.err(used.pos, format!("import: \"{}\" нужен аргумент \"{name}\"", used.name), Some(format!("import: {{ {}: {{ {name}: значение }} }}", used.name)));
                    return Some(invalid(node));
                }
            }
            rest = after;
        }
        out.push_str(rest);
        Some(Node { pos: node.pos, kind: Kind::Scalar { text: out, quoted }, had_invalid_keys: false })
    }

    /// An argument as it was given. It has no arguments itself: those of the snippet around it are in it already.
    fn argument(&mut self, value: &Node, used: &Use<'_>) -> Option<Node> {
        self.spend_on(value, used.pos)?;
        let kind = match &value.kind {
            Kind::Null => Kind::Null,
            Kind::Invalid => Kind::Invalid,
            Kind::Scalar { text, quoted } => Kind::Scalar { text: text.clone(), quoted: *quoted },
            Kind::Seq(items) => Kind::Seq(items.iter().map(|item| self.argument(item, used)).collect::<Option<_>>()?),
            Kind::Map(entries) => {
                let copied = entries.iter().map(|e| Some(Entry { key: e.key.clone(), key_pos: e.key_pos, value: self.argument(&e.value, used)? }));
                Kind::Map(copied.collect::<Option<_>>()?)
            }
        };
        Some(Node { pos: value.pos, kind, had_invalid_keys: value.had_invalid_keys })
    }
}

/// A node about which an error has been told.
fn invalid(node: &Node) -> Node {
    Node { pos: node.pos, kind: Kind::Invalid, had_invalid_keys: false }
}
