//! Files from the disk: a route with `files` answers GET and HEAD with what lies below a directory,
//! alone or in front of its servers.
//!
//! A request goes three steps. [`Files::ask`] reads from its head which name it asks for, while
//! it is decided, and mostly finds the file as well: what was asked for lately is in memory. [`shelf`]
//! brings the rest from the disk without holding up the thread. The exchange then sends it like the answer of a
//! server, with the rules, the compression and the limits of the route.

mod read;
mod shelf;

use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use uniproxy_config::model::{self, PathMatch, Precompressed, Symlinks};
use uniproxy_files::{Answer, Coding, Codings, Named, Options, accepted, name};
use uniproxy_h1::{BodyKind, Method, Request};
use uniproxy_rt::file::Links;

pub(crate) use read::{Reader, send_file, send_parts};
pub(crate) use shelf::{Content, Entry, Found, Shelf};

/// `files` of a route.
#[derive(Debug)]
pub(crate) struct Files {
    root: PathBuf,
    index: Vec<String>,
    fallback: Option<String>,
    /// So many parts at the beginning of a name belong to the path of the route alone.
    strip: usize,
    names: Options,
    listing: bool,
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

impl Files {
    pub fn new(of: &model::Files, path: &PathMatch, alone: bool, config_dir: Option<&Path>) -> Arc<Files> {
        let strip = match path {
            PathMatch::Prefix(p) if of.strip => p.split('/').filter(|part| !part.is_empty()).count(),
            _ => 0,
        };
        Arc::new(Files {
            root: config_dir.map_or_else(|| of.root.clone(), |dir| dir.join(&of.root)),
            index: of.index.clone(),
            fallback: of.fallback.clone(),
            strip,
            names: Options { hidden: of.hidden },
            listing: of.listing,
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
    /// the rules have left it, `came` the path and the query that the client sent, and `head` whether
    /// it sent a HEAD: a rule may have changed the method, but not what the client waits for.
    pub fn ask(&self, (shelf, route): (&Shelf, usize), req: &Request<'_, '_>, came: &[u8], head: bool, body: BodyKind) -> Option<Ask> {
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
        let (path, query) = split_query(target);
        let elsewhere;
        let (file, dir) = match name(path, self.names) {
            Named::File { file, dir } => (file, dir),
            Named::NotFound => return or(Ask::NotFound),
            // The client is sent to the one path that the rules know, unless it is a rule that
            // wrote this one: the client does not know of that.
            Named::Elsewhere(at) if target == came => return or(Ask::Elsewhere([&at, query].concat())),
            Named::Elsewhere(at) => {
                elsewhere = at;
                match name(&elsewhere, self.names) {
                    Named::File { file, dir } => (file, dir),
                    _ => return or(Ask::NotFound),
                }
            }
        };
        let Some(name) = strip(&file, self.strip) else { return or(Ask::NotFound) };
        if is_php(name) {
            return or(Ask::NotFound);
        }
        let of = |wanted: &'static [u8]| req.headers.iter().filter(move |h| h.name.eq_ignore_ascii_case(wanted)).map(|h| h.value);
        let codings = accepted(of(b"accept-encoding"), &self.codings);
        let conditions = req.headers.iter().filter(|h| CONDITIONS.iter().any(|c| h.name.eq_ignore_ascii_case(c))).map(|h| (h.name, h.value));
        let known = match (dir, self.index.first()) {
            (false, _) => shelf.known(route, b"", name, codings),
            // The first index there is counts.
            (true, Some(index)) if !is_php(index.as_bytes()) => shelf.known(route, name, index.as_bytes(), codings),
            _ => None,
        };
        if let Some(entry) = known {
            let answer = conditions.clone().next().is_some().then(|| entry.answer(conditions, head));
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

/// `name` without its first `parts` parts; `None` if it does not have as many.
fn strip(name: &[u8], parts: usize) -> Option<&[u8]> {
    if parts == 0 {
        return Some(name);
    }
    let mut left = name.splitn(parts + 1, |b| *b == b'/');
    let had = left.by_ref().take(parts).filter(|part| !part.is_empty()).count();
    (had == parts).then(|| left.next().unwrap_or(b""))
}

/// Whether `name` is the source of a PHP program: `.php`, `.php7`, `.phtml`, `.phar`, `.phps`. It is
/// never sent, for there may be passwords in it.
fn is_php(name: &[u8]) -> bool {
    let last = name.rsplit(|b| *b == b'/').next().unwrap_or(name);
    // `x.php.bak` and `x.php~` are what editors and people leave behind.
    last.split(|b| *b == b'.').skip(1).any(|ext| {
        let ext = ext.strip_suffix(b"~").unwrap_or(ext);
        let (php, version) = ext.split_at(ext.len().min(3));
        [&b"phtml"[..], b"phar", b"phps"].iter().any(|e| ext.eq_ignore_ascii_case(e)) || php.eq_ignore_ascii_case(b"php") && version.iter().all(u8::is_ascii_digit)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_path_of_the_route_is_taken_off() {
        assert_eq!(strip(b"a/b/c", 0), Some(&b"a/b/c"[..]));
        assert_eq!(strip(b"a/b/c", 1), Some(&b"b/c"[..]));
        assert_eq!(strip(b"a/b/c", 2), Some(&b"c"[..]));
        assert_eq!(strip(b"a/b/c", 3), Some(&b""[..]));
        assert_eq!(strip(b"a", 2), None);
        assert_eq!(strip(b"", 1), None);
    }

    #[test]
    fn sources_of_php_are_known_by_their_names() {
        for name in ["index.php", "a/b.PHP", "x.php5", "x.phtml", "x.phar", "x.phps", "wp-config.php.bak", "wp-config.php~", "x.php.gz"] {
            assert!(is_php(name.as_bytes()), "{name}");
        }
        for name in ["php", "a.php/b.css", "x.phpx", "x.html", "php.html", "x.php-notes.txt", ""] {
            assert!(!is_php(name.as_bytes()), "{name}");
        }
    }
}
