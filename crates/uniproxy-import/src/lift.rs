//! Which `http-request set-header` / `del-header` may become the native `headers:` of a route.
//!
//! UniProxy applies a route's native headers after the site's and the route's `http_request` rules,
//! after the route choice and after the cache lookup. HAProxy applies each rule where it stands, so
//! a header that something after the rule can see keeps its rule in `http_request`. The file is read
//! as a whole: a reader may be a named ACL, a condition of `use_backend`, a `balance hdr()`, a log
//! format, a rule of a backend, or a reader of all headers, which names none of them. Agents (SPOE) read
//! what their own files say, and are asked before the native headers are applied.

use std::collections::HashSet;

use crate::sections::Directive;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lift {
    names: HashSet<String>,
}

impl Lift {
    /// The names of `directives` (as HAProxy reads them, after `setenv`) whose native rules may be
    /// lifted. `caches`: the file has a `cache` section.
    pub fn of(directives: &[&Directive], caches: bool) -> Lift {
        let lines: Vec<String> = directives.iter().map(|d| d.src.to_ascii_lowercase()).collect();
        let natives: Vec<Option<String>> = directives.iter().map(|d| native_name(d)).collect();
        // A reader that does not name the header, agents, a dynamic header block, or an early `allow`:
        // every header stays in place so rule order and short-circuits are preserved.
        if caches
            || directives.iter().any(|d| asks_agents(d))
            || lines.iter().any(|l| reads_every_header(l))
            || directives.iter().any(|d| stops_or_mutates_dynamically(d))
        {
            return Lift::default();
        }
        let auth = directives.iter().zip(&lines).any(|(d, l)| is_auth_rule(d, l));
        let cookies = lines.iter().any(|l| reads_cookies(l));
        let coding = lines.iter().any(|l| uses_coding(l));
        let mut names = HashSet::new();
        for name in natives.iter().flatten() {
            // Headers that UniProxy handles or validates before route headers, or that are read
            // implicitly by auth, cookies, or compression/decompression, stay in `http_request`.
            if name == "host"
                || name.starts_with("x-forwarded-")
                || is_framing_or_hop(name)
                || !is_plain(name)
                || (auth && matches!(name.as_str(), "authorization" | "proxy-authorization"))
                || (cookies && name == "cookie")
                || (coding && matches!(name.as_str(), "accept-encoding" | "content-encoding"))
            {
                continue;
            }
            // Any other line that mentions the name may read it, through a name or a condition.
            let read = lines
                .iter()
                .zip(&natives)
                .any(|(line, own)| own.as_deref() != Some(name) && names_header(line, name));
            if !read {
                names.insert(name.clone());
            }
        }
        Lift { names }
    }

    pub fn allows(&self, name: &str) -> bool {
        self.names.contains(name)
    }
}

/// A line that reads all headers, or uses the cache, whose key can be built from any header.
fn reads_every_header(line: &str) -> bool {
    ["hdrs", "hdr_cnt", "fhdr_cnt", "hdr_names", "cache-use", "cache-store"]
        .iter()
        .any(|w| line.contains(w))
}

/// Rules that stop `http-request` evaluation while forwarding (`allow`), or touch headers chosen at
/// runtime (`*-headers-bin`, pattern `del-header`).
fn stops_or_mutates_dynamically(d: &Directive) -> bool {
    let words = &d.words;
    let is_allow = words.first().is_some_and(|w| w.is("http-request"))
        && words.get(1).is_some_and(|w| w.is("allow"));
    is_allow
        || words.iter().any(|w| {
            w.is("del-headers-bin") || w.is("set-headers-bin") || w.is("add-headers-bin")
        })
        || (words.iter().any(|w| w.is("del-header"))
            && words.windows(2).any(|p| p[0].is("-m") && !p[1].is("str")))
}

/// `filter spoe`, `filter-config spoe`, and the rules that ask agents by themselves.
fn asks_agents(d: &Directive) -> bool {
    let is_filter = d.words[0].is("filter") || d.words[0].is("filter-config");
    (is_filter && d.words.get(1).is_some_and(|w| w.is("spoe"))) || d.words.iter().any(|w| w.is("send-spoe-group"))
}

/// Letters, digits and dashes. Names with anything else are what `http-restrict-req-hdr-names` looks for
/// (and what a FastCGI application is spared), after the rules and before the native headers.
fn is_plain(name: &str) -> bool {
    name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Framing and hop-by-hop headers rejected in native `headers.set`.
fn is_framing_or_hop(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "content-length"
            | "keep-alive"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn reads_cookies(line: &str) -> bool {
    line.contains("cook(")
        || line.contains("cook_")
        || line
            .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
            .any(|w| w == "cookie" || w == "rdp-cookie")
}

fn uses_coding(line: &str) -> bool {
    matches!(line.split_whitespace().next(), Some("compression" | "decompression"))
}

/// Whether `line` names the header `name` as a word: `hdr(x-a)`, `set-header X-A`, `balance hdr(x-a)`.
/// On `server` / `default-server` / `server-template` lines only expressions (`(...)` or `%[...]`,
/// e.g. `sni`, `pool-conn-name`, `usesrc hdr_ip(...)`, `set-proxy-v2-tlv-fmt`) read headers, so a
/// server's own name does not prevent lifting.
fn names_header(line: &str, name: &str) -> bool {
    let is_word = |s: &str| {
        s.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
            .any(|word| word == name)
    };
    if matches!(line.split_whitespace().next(), Some("server" | "default-server" | "server-template")) {
        return line.split('(').skip(1).any(|after| {
            let inside = after.split(')').next().unwrap_or(after);
            is_word(inside)
        });
    }
    is_word(line)
}

fn is_auth_rule(d: &Directive, line: &str) -> bool {
    // (The login of a statistics page is one of the rules, too.)
    line.contains("http_auth")
        || d.words.first().is_some_and(|w| w.is("stats"))
        || (d.words.first().is_some_and(|w| w.is("http-request"))
            && d.words.get(1).is_some_and(|w| w.is("auth")))
}

/// The header of a plain `http-request set-header NAME VALUE` or `del-header NAME` (no condition,
/// no `%` in the value): the shape the importer lifts, read from the words as the importer reads them.
fn native_name(d: &Directive) -> Option<String> {
    let words = &d.words;
    if words.first().is_none_or(|w| !w.is("http-request")) {
        return None;
    }
    match (words.get(1).map(|w| w.text.as_str()), &words[words.len().min(2)..]) {
        (Some("set-header"), [name, value]) if !value.text.contains('%') => Some(name.text.to_ascii_lowercase()),
        (Some("del-header"), [name]) => Some(name.text.to_ascii_lowercase()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::Lift;
    use crate::lexer::{self, Split};
    use crate::env::Env;
    use crate::sections::Directive;

    fn dir(line: &str) -> Directive {
        let Split { words, src, .. } = lexer::split(line, &Env::default()).unwrap();
        Directive { line: 1, words, src }
    }

    #[test]
    fn a_name_read_by_another_line_is_not_lifted() {
        let lift = Lift::of(&[&dir("http-request del-header X-A"), &dir("acl a req.hdr(x-a) -m found")], false);
        assert!(!lift.allows("x-a"));
    }

    #[test]
    fn a_plain_name_is_lifted_and_a_conditional_one_is_not_native() {
        let lift = Lift::of(&[&dir("http-request set-header X-B 1"), &dir("http-request set-header X-C 2 if ok")], false);
        assert!(lift.allows("x-b"));
        assert!(!lift.allows("x-c"));
    }
}
