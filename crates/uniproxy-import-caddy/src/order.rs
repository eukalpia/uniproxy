//! The order in which Caddy runs directives. It is fixed and is not that of the file: only `route` keeps that.

use std::rc::Rc;

use uniproxy_import_base::diag::Diags;

use crate::matcher::Set;
use crate::tree::Stmt;

/// The standard directives in their order. (`handle_path` stands with `handle`.)
const STANDARD: [&str; 37] = [
    "tracing", "map", "vars", "fs", "root", "log_append", "log_skip", "log_name", "log_level", "header", "copy_response_headers", "request_body", "timeouts", "redir", "method", "rewrite", "uri", "try_files", "basic_auth",
    "forward_auth", "request_header", "encode", "push", "intercept", "templates", "invoke", "handle", "route", "abort", "error", "copy_response", "respond", "metrics", "reverse_proxy", "php_fastcgi", "file_server",
    "acme_server",
];

#[derive(Debug, Clone)]
pub struct Order(Vec<String>);

impl Default for Order {
    fn default() -> Order {
        Order(STANDARD.iter().map(|name| (*name).to_owned()).collect())
    }
}

/// The name under which a directive is sorted and grouped.
pub fn canonical(name: &str) -> &str {
    match name {
        "handle_path" => "handle",
        "basicauth" => "basic_auth",
        "skip_log" => "log_skip",
        name => name,
    }
}

impl Order {
    pub fn place(&self, name: &str) -> Option<usize> {
        self.0.iter().position(|n| n == canonical(name))
    }

    /// `order <directive> first|last|before <other>|after <other>` of the global options.
    pub fn change(&mut self, stmt: &Stmt, diags: &mut Diags) {
        let args = stmt.args();
        let (name, at) = match args.as_slice() {
            [name, "first"] => (*name, Some(0)),
            [name, "last"] => (*name, Some(usize::MAX)),
            [name, side @ ("before" | "after"), other] => {
                let without: Vec<&String> = self.0.iter().filter(|n| *n != canonical(name)).collect();
                let place = without.iter().position(|n| *n == canonical(other));
                (*name, place.map(|i| i + usize::from(*side == "after")))
            }
            _ => {
                stmt.spot.error(diags, "order: нужно <директива> first, last, before <другая> или after <другая>");
                return;
            }
        };
        let Some(at) = at else {
            stmt.spot.error(diags, "order: второй директивы нет в порядке");
            return;
        };
        self.0.retain(|n| n != canonical(name));
        self.0.insert(at.min(self.0.len()), canonical(name).to_owned());
    }

    /// Sorts the directives of a block as Caddy does: by name, and those of one name by their matchers. What is
    /// between two of them that cannot be compared depends on the way of sorting, so it is the same: insertion.
    pub fn sort<T>(&self, all: &mut [T], of: impl Fn(&T) -> (&str, Option<&Rc<Set>>)) {
        let place = |item: &T| self.place(of(item).0).unwrap_or(usize::MAX);
        all.sort_by_key(|item| place(item));
        let mut from = 0;
        while from < all.len() {
            let name = place(&all[from]);
            let to = all[from..].iter().position(|item| place(item) != name).map_or(all.len(), |n| from + n);
            let group = &mut all[from..to];
            let reversed = matches!(canonical(of(&group[0]).0), "vars" | "log_level");
            for i in 1..group.len() {
                let mut j = i;
                while j > 0 && comes_first(of(&group[j]).1, of(&group[j - 1]).1) != reversed {
                    group.swap(j, j - 1);
                    j -= 1;
                }
            }
            from = to;
        }
    }
}

/// Whether a directive with the matcher `a` runs before one of its name with `b`, written before it.
fn comes_first(a: Option<&Rc<Set>>, b: Option<&Rc<Set>>) -> bool {
    let path = |set: Option<&Rc<Set>>| set.and_then(|s| s.single_path().map(str::to_owned));
    match (path(a), path(b)) {
        (Some(a), Some(b)) => {
            let (bare_a, bare_b) = (a.strip_suffix('*').unwrap_or(&a), b.strip_suffix('*').unwrap_or(&b));
            if bare_a == bare_b {
                return a.len() < b.len();
            }
            if bare_a.len() == bare_b.len() { bare_a < bare_b } else { bare_a.len() > bare_b.len() }
        }
        _ => a.is_some() && b.is_none(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::matcher::Part;
    use crate::tree::Spot;

    fn sorted(all: &[&str]) -> Vec<String> {
        let mut items: Vec<(String, Option<Rc<Set>>)> = all
            .iter()
            .map(|text| match text.split_once(' ') {
                None => ((*text).to_owned(), None),
                Some((name, "@other")) => (name.to_owned(), Some(Rc::new(Set { name: None, parts: vec![Part::Method(vec!["GET".into()])], spot: Spot::default() }))),
                Some((name, path)) => (name.to_owned(), Some(Rc::new(Set::of_path(path, &Spot::default())))),
            })
            .collect();
        Order::default().sort(&mut items, |(name, set)| (name, set.as_ref()));
        items.iter().map(|(name, set)| set.as_ref().and_then(|s| s.single_path()).map_or(name.clone(), |p| format!("{name} {p}"))).collect()
    }

    #[test]
    fn by_name_and_then_by_the_path() {
        assert_eq!(sorted(&["file_server", "reverse_proxy /api/*", "redir /a", "header", "encode"]), ["header", "redir /a", "encode", "reverse_proxy /api/*", "file_server"]);
        assert_eq!(sorted(&["handle", "handle /a*", "handle /a/b/*", "handle /a", "handle_path /a/b/c/*"]), ["handle_path /a/b/c/*", "handle /a/b/*", "handle /a", "handle /a*", "handle"]);
        assert_eq!(sorted(&["respond /bb", "respond /aa"]), ["respond /aa", "respond /bb"]);
    }

    #[test]
    fn other_matchers_keep_their_order_and_come_before_none() {
        assert_eq!(sorted(&["header", "header /x", "header @other"]), ["header /x", "header", "header"]);
        assert_eq!(sorted(&["header", "header @other", "header /x"]), ["header", "header /x", "header"]);
    }

    #[test]
    fn variables_go_the_other_way_so_that_the_most_special_wins() {
        assert_eq!(sorted(&["vars /a/b", "vars /a", "vars"]), ["vars", "vars /a", "vars /a/b"]);
    }
}
