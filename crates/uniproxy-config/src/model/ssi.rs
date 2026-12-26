//! `ssi`: pages that include others of their site.

use std::time::Duration;

use super::global::ByteSize;

/// The `ssi` of a site or of a route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsiUse {
    /// `off`: pages stay as they are, also when the site says otherwise.
    Off,
    On(Ssi),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ssi {
    /// Types of content (`text/html`, `text/*`), in lower case. `[text/html]` by default.
    pub types: Vec<String>,
    /// A command that fails leaves nothing in the page.
    pub silent: bool,
    /// The most includes for one answer, with those of the pages that it includes.
    pub max_includes: u32,
    /// The largest text of one include.
    pub max_size: ByteSize,
    /// For all includes of one answer together.
    pub timeout: Duration,
}

impl Default for Ssi {
    fn default() -> Ssi {
        Ssi { types: vec!["text/html".to_owned()], silent: false, max_includes: 100, max_size: ByteSize(1 << 20), timeout: Duration::from_secs(10) }
    }
}
