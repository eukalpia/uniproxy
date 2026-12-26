//! `stats`: a route that answers with the statistics page of the process.

use std::time::Duration;

use super::route::{PathMatch, RuleText};

/// The page of one route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatsPage {
    /// Whatever path with its query begins with this is for the page (HAProxy `stats uri`).
    pub uri: String,
    /// The heading. `None`: that of the program.
    pub title: Option<String>,
    pub description: Shown,
    pub node: Shown,
    /// Whether the version of the program is shown.
    pub version: bool,
    /// How often a browser asks for the page again.
    pub refresh: Option<Duration>,
    /// The frontends, routes and TCP listeners that the page knows of, by name. Empty: all.
    pub scope: Vec<String>,
    /// The mode and the numbers of the proxies are shown as well (HAProxy `stats show-legends`).
    pub legends: bool,
    /// `if ...` and `unless ...`: whoever fits one of them may change the state of servers. Empty: nobody.
    pub admin: Vec<RuleText>,
    /// It is written that everybody may see the page.
    pub public: bool,
    /// Where it is written.
    pub line: usize,
    pub col: usize,
}

impl StatsPage {
    /// Whether a request for the page at `uri` can have a path that fits `path`.
    pub fn may_be_at(uri: &str, path: &PathMatch) -> bool {
        match (path, uri.split_once('?')) {
            (PathMatch::Exact(p), Some((uri, _))) => p == uri,
            (PathMatch::Exact(p), None) => p.starts_with(uri),
            (PathMatch::Prefix(p), Some((uri, _))) => uri.strip_prefix(p.as_str()).is_some_and(|rest| rest.is_empty() || rest.starts_with('/')),
            (PathMatch::Prefix(p), None) => uri.starts_with(p.as_str()) || p.starts_with(uri),
        }
    }
}

/// A text on the page that the process may have as well.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Shown {
    #[default]
    No,
    /// `true`: that of `run`.
    Own,
    Text(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_behind_a_path_is_there_when_its_address_fits() {
        let (exact, prefix) = (|p: &str| PathMatch::Exact(p.into()), |p: &str| PathMatch::Prefix(p.into()));
        for (uri, path, fits) in [
            ("/haproxy?stats", prefix(""), true),
            ("/haproxy?stats", prefix("/haproxy"), true),
            ("/haproxy?stats", exact("/haproxy"), true),
            ("/haproxy?stats", prefix("/api"), false),
            ("/haproxy?stats", exact("/haproxy2"), false),
            ("/api/stats?x", prefix("/api"), true),
            ("/apis?x", prefix("/api"), false),
            ("/stats", prefix("/stats"), true),
            ("/", prefix("/stats"), true),
            ("/st", exact("/stats"), true),
            ("/stats", exact("/st"), false),
        ] {
            assert_eq!(StatsPage::may_be_at(uri, &path), fits, "{uri} {path:?}");
        }
    }
}
