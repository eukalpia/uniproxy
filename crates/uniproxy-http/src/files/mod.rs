//! Files from the disk: a route with `files` answers GET and HEAD with what lies below a directory,
//! alone or in front of its servers.
//!
//! A request goes three steps. [`Files::ask`] reads from its head which name it asks for, while
//! it is decided, and mostly finds the file as well: what was asked for lately is in memory. [`shelf`]
//! brings the rest from the disk without holding up the thread. The exchange then sends it like the answer of a
//! server, with the rules, the compression and the limits of the route.

mod quick;
mod read;
mod shelf;

use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use uniproxy_config::model::{self, Fallback, PathMatch, Precompressed, Symlinks, is_program_source};
use uniproxy_files::{Answer, Coding, Codings, Named, Options, accepted, name};
use uniproxy_h1::{BodyKind, Method, Request};
use uniproxy_rt::file::Links;

use crate::replace::Replace;
use crate::service::ProxyRoute;
use crate::ssi::Ssi;

pub(crate) use quick::Quick;
pub(crate) use read::{Reader, post_parts, send_file, send_parts};
pub(crate) use shelf::{Content, Entry, Found, Shelf};

/// `files` of a route.
#[derive(Debug)]
pub(crate) struct Files {
    root: PathBuf,
    index: Vec<String>,
    fallback: Vec<Fallback>,
    /// Exact leading path segments belonging to the route prefix when `strip` is enabled.
    strip: Vec<Vec<u8>>,
    names: Options,
    listing: bool,
    /// Any file of a directory may be its index.
    random_index: bool,
    /// The compressed neighbours that are looked for, the best first.
    codings: Vec<Coding>,
    links: Links,
    /// There are no servers: what is not found is not found.
    pub alone: bool,
    /// The operator knows of a link that is not followed.
    told: AtomicBool,
}

/// What a request wants of the files of its route.
pub(crate) enum Ask {
    /// It is there. With the answer to the conditions of the request, if it sets some.
    Here(Rc<Entry>, Option<Answer>),
    /// It has to be looked for.
    File(Box<Wanted>),
    /// The one spelling of the path, with its query.
    Elsewhere(Vec<u8>),
    NotFound,
    /// Files take GET and HEAD alone.
    NotAllowed,
}

/// A file, as the request names it.
#[derive(Debug)]
pub(crate) struct Wanted {
    /// Below the root of the files; empty for the root itself.
    pub name: Vec<u8>,
    /// The path ends with a slash.
    pub dir: bool,
    /// The path as the client sent it, and what follows it, with the question mark.
    pub path: Vec<u8>,
    pub query: Vec<u8>,
    pub codings: Codings,
    pub head: bool,
    /// The fields that ask for a part of the file, or for it only if it has changed.
    pub conditions: Vec<(Vec<u8>, Vec<u8>)>,
}

/// The fields of [`Wanted::conditions`].
const CONDITIONS: [&[u8]; 6] = [b"if-match", b"if-none-match", b"if-modified-since", b"if-unmodified-since", b"if-range", b"range"];

/// Who changes files on their way to the client. A client knows nothing of the file then, and cannot ask for a part of
/// it, or whether it is still what it was.
#[derive(Clone, Copy, Default)]
pub(crate) struct Changes<'a> {
    ssi: Option<&'a Ssi>,
    replace: Option<&'a Replace>,
}

impl<'a> Changes<'a> {
    pub fn of(route: &'a ProxyRoute) -> Changes<'a> {
        Changes { ssi: route.ssi.as_deref(), replace: route.replace.as_deref() }
    }

    /// Whether the condition `name` counts for `entry`.
    fn heed(self, name: &[u8], entry: &Entry) -> bool {
        let Some(kind) = entry.plain_type() else { return true };
        if self.ssi.is_some_and(|ssi| ssi.reads(kind)) {
            return false;
        }
        match self.replace {
            // With the same texts for everybody the file has its tag, a weak one.
            Some(replace) if replace.changes(kind) => !replace.asks() && [&b"if-none-match"[..], b"if-match"].iter().any(|n| name.eq_ignore_ascii_case(n)),
            _ => true,
        }
    }

    /// The answer to a request for `entry` with these `conditions`. `None`: none of them counts.
    pub fn answer<'c>(self, entry: &Entry, conditions: impl Iterator<Item = (&'c [u8], &'c [u8])> + Clone, head: bool) -> Option<Answer> {
        let counting = conditions.filter(|(name, _)| self.heed(name, entry));
        counting.clone().next().is_some().then(|| entry.answer(counting, head))
    }
}

impl Files {
    pub fn new(of: &model::Files, path: &PathMatch, alone: bool, config_dir: Option<&Path>) -> Arc<Files> {
        let strip = match path {
            PathMatch::Prefix(p) if of.strip => p
                .split('/')
                .filter(|part| !part.is_empty())
                .map(|part| part.as_bytes().to_vec())
                .collect(),
            _ => Vec::new(),
        };
        Arc::new(Files {
            root: config_dir.map_or_else(|| of.root.clone(), |dir| dir.join(&of.root)),
            index: of.index.clone(),
            fallback: of.fallback.clone(),
            strip,
            names: Options { hidden: of.hidden },
            listing: of.listing,
            random_index: of.random_index,
            codings: of
                .precompressed
                .iter()
                .map(|c| match c {
                    Precompressed::Br => Coding::Br,
                    Precompressed::Zstd => Coding::Zstd,
                    Precompressed::Gzip => Coding::Gzip,
                })
                .collect(),
            links: match of.symlinks {
                Symlinks::Inside => Links::Inside,
                Symlinks::None => Links::Refuse,
                Symlinks::Any => Links::Follow,
            },
            alone,
            told: AtomicBool::new(false),
        })
    }

    /// What `req` wants of the files, or `None` if it is for the servers. `req` is the request as
    /// the rules have left it, `came` the path and the query that the client sent, `unsigned` the same without the
    /// signature in the path if there is one, and `head` whether it sent a HEAD: a rule may have changed the method, but
    /// not what the client waits for.
    pub fn ask(&self, (shelf, route, changes): (&Shelf, usize, Changes<'_>), req: &Request<'_, '_>, (came, unsigned): (&[u8], Option<&[u8]>), head: bool, body: BodyKind) -> Option<Ask> {
        // What is not to be found here is the servers' business, if there are any: an application
        // may see a difference between two spellings of a path that is none for files.
        let or = |ask| self.alone.then_some(ask);
        if !matches!(req.method, Method::Get | Method::Head) {
            return or(Ask::NotAllowed);
        }
        if body != BodyKind::None && !self.alone {
            return None;
        }
        let target = crate::head::split_target(req.target).1;
        if target.as_ref() != came {
            // Even after a rewrite, what the client sent must be in its canonical spelling so
            // rules evaluated on the original path saw the same path segments.
            let (came_path, came_query) = split_query(came);
            let seen = match unsigned {
                // (A signature is no part of the name, which may be one that is only good at the beginning.)
                Some(origin) if matches!(name(split_query(origin).0, self.names), Named::File { .. }) => None,
                _ => Some(name(came_path, self.names)),
            };
            match seen {
                None | Some(Named::File { .. }) => {}
                Some(Named::Elsewhere(at)) => return or(Ask::Elsewhere([&at, came_query].concat())),
                Some(Named::NotFound) => return or(Ask::NotFound),
            }
        }
        let (path, query) = split_query(&target);
        let elsewhere;
        let (file, dir) = match name(path, self.names) {
            Named::File { file, dir } => (file, dir),
            Named::NotFound => return or(Ask::NotFound),
            // The client is sent to the one path that the rules know, unless it is a rule that
            // wrote this one: the client does not know of that.
            Named::Elsewhere(at) if target.as_ref() == came => return or(Ask::Elsewhere([&at, query].concat())),
            Named::Elsewhere(at) => {
                elsewhere = at;
                match name(&elsewhere, self.names) {
                    Named::File { file, dir } => (file, dir),
                    _ => return or(Ask::NotFound),
                }
            }
        };
        let Some(name) = strip(&file, &self.strip) else { return or(Ask::NotFound) };
        if is_program_source(name) {
            return or(Ask::NotFound);
        }
        let of = |wanted: &'static [u8]| req.headers.iter().filter(move |h| h.name.eq_ignore_ascii_case(wanted)).map(|h| h.value);
        let codings = accepted(of(b"accept-encoding"), &self.codings);
        let conditions = req.headers.iter().filter(|h| CONDITIONS.iter().any(|c| h.name.eq_ignore_ascii_case(c))).map(|h| (h.name, h.value));
        let known = match (dir, self.index.first()) {
            (false, _) => shelf.known(route, b"", name, codings),
            // The first index there is counts.
            (true, Some(index)) if !is_program_source(index.as_bytes()) => shelf.known(route, name, index.as_bytes(), codings),
            _ => None,
        };
        if let Some(entry) = known {
            let answer = changes.answer(&entry, conditions, head);
            return Some(Ask::Here(entry, answer));
        }
        let (path, query) = split_query(came);
        Some(Ask::File(Box::new(Wanted {
            name: name.to_vec(),
            dir,
            path: path.to_vec(),
            query: query.to_vec(),
            codings,
            head,
            conditions: conditions.map(|(name, value)| (name.to_vec(), value.to_vec())).collect(),
        })))
    }
}

/// A path, and its query with the question mark.
fn split_query(target: &[u8]) -> (&[u8], &[u8]) {
    target.split_at(target.iter().position(|b| *b == b'?').unwrap_or(target.len()))
}

/// Removes `prefix` segments from `name` only when each leading segment matches the route's
/// prefix exactly; `None` if `name` has fewer segments or any leading segment differs.
fn strip<'a>(name: &'a [u8], prefix: &[Vec<u8>]) -> Option<&'a [u8]> {
    if prefix.is_empty() {
        return Some(name);
    }
    let mut left = name.splitn(prefix.len() + 1, |b| *b == b'/');
    for expected in prefix {
        if left.next() != Some(expected.as_slice()) {
            return None;
        }
    }
    Some(left.next().unwrap_or(b""))
}

/// Whether `name` is an SVG compressed with gzip (`.svgz`), which is sent as such.
fn is_svgz(name: &[u8]) -> bool {
    name.len() >= 5 && name[name.len() - 5..].eq_ignore_ascii_case(b".svgz")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_path_of_the_route_is_taken_off() {
        let p = |parts: &[&[u8]]| -> Vec<Vec<u8>> { parts.iter().map(|s| s.to_vec()).collect() };
        assert_eq!(strip(b"a/b/c", &p(&[])), Some(&b"a/b/c"[..]));
        assert_eq!(strip(b"a/b/c", &p(&[b"a"])), Some(&b"b/c"[..]));
        assert_eq!(strip(b"a/b/c", &p(&[b"a", b"b"])), Some(&b"c"[..]));
        assert_eq!(strip(b"a/b/c", &p(&[b"a", b"b", b"c"])), Some(&b""[..]));
        assert_eq!(strip(b"a;x/b/c", &p(&[b"a"])), None);
        assert_eq!(strip(b"a", &p(&[b"a", b"b"])), None);
        assert_eq!(strip(b"", &p(&[b"a"])), None);
    }

    #[test]
    fn sources_of_php_are_known_by_their_names() {
        for name in ["index.php", "a/b.PHP", "x.php5", "x.phtml", "x.phar", "x.phps", "wp-config.php.bak", "wp-config.php~", "x.php.gz"] {
            assert!(is_program_source(name.as_bytes()), "{name}");
        }
        for name in ["php", "a.php/b.css", "x.phpx", "x.html", "php.html", "x.php-notes.txt", ""] {
            assert!(!is_program_source(name.as_bytes()), "{name}");
        }
    }

    #[test]
    fn strip_rejects_segments_with_path_parameters_that_differ_from_route_prefix() {
        let mut cfg = model::Files::new("/tmp");
        cfg.strip = true;
        let files = Files::new(&cfg, &PathMatch::Prefix("/assets".to_owned()), true, None);
        let shelf = Shelf::new(1, 32);
        let req = Request { method: Method::Get, target: b"/assets;x/private/a.txt", version: uniproxy_h1::Version::Http11, headers: &[] };
        let ask = files.ask((&shelf, 0, Changes::default()), &req, (b"/assets;x/private/a.txt", None), false, BodyKind::None);
        assert!(matches!(ask, Some(Ask::NotFound)), "path parameter segment must not be stripped as /assets");
    }

    #[test]
    fn non_canonical_client_path_redirects_even_after_rewrite() {
        let cfg = model::Files::new("/tmp");
        let files = Files::new(&cfg, &PathMatch::Prefix("/app".to_owned()), true, None);
        let shelf = Shelf::new(1, 32);
        // Client sent `/app/%70rivate/x`; a rule rewrote `/app` away leaving `/%70rivate/x`.
        let req = Request { method: Method::Get, target: b"/%70rivate/x", version: uniproxy_h1::Version::Http11, headers: &[] };
        let ask = files.ask((&shelf, 0, Changes::default()), &req, (b"/app/%70rivate/x", None), false, BodyKind::None);
        assert!(
            matches!(ask, Some(Ask::Elsewhere(ref at)) if at == b"/app/private/x"),
            "non-canonical client path must redirect to canonical spelling before serving"
        );
    }
}
