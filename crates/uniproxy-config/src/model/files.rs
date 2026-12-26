//! `files`: a route that serves files from the disk, alone or in front of its servers.

use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Files {
    /// The directory, as written. A relative path is relative to the directory of the configuration.
    pub root: PathBuf,
    /// Names tried in this order for a path that ends with `/`.
    pub index: Vec<String>,
    /// The file for a path that names nothing, below `root` and without a slash in front. Only on a
    /// route without servers: with servers, what is not found goes to them.
    pub fallback: Option<String>,
    /// The prefix of the route's path is not part of the name on the disk.
    pub strip: bool,
    /// The compressed neighbours of a file that may be sent instead of it, the best first.
    pub precompressed: Vec<Precompressed>,
    /// Names that begin with a dot are served as well.
    pub hidden: bool,
    /// A directory without an index is shown as a list.
    pub listing: bool,
    pub symlinks: Symlinks,
    /// Some file of a directory is the index of it, another one every time. `index` is empty then.
    pub random_index: bool,
}

/// `a.css.br`, `a.css.zst` and `a.css.gz` beside `a.css`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Precompressed {
    Br,
    Zstd,
    Gzip,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Symlinks {
    /// Followed while they stay below `root`.
    #[default]
    Inside,
    /// Not found.
    None,
    /// Followed wherever they lead.
    Any,
}

impl Files {
    /// `root` with the defaults.
    pub fn new(root: impl Into<PathBuf>) -> Files {
        Files {
            root: root.into(),
            index: vec!["index.html".to_owned()],
            fallback: None,
            strip: false,
            precompressed: vec![Precompressed::Br, Precompressed::Zstd, Precompressed::Gzip],
            hidden: false,
            listing: false,
            symlinks: Symlinks::Inside,
            random_index: false,
        }
    }
}

/// Whether `name` is the source of a PHP program: `.php`, `.php7`, `.phtml`, `.phar`, `.phps`. It is
/// never sent, for there may be passwords in it.
pub fn is_program_source(name: &[u8]) -> bool {
    let last = name.rsplit(|b| *b == b'/').next().unwrap_or(name);
    // `x.php.bak` and `x.php~` are what editors and people leave behind.
    last.split(|b| *b == b'.').skip(1).any(|ext| {
        let ext = ext.strip_suffix(b"~").unwrap_or(ext);
        let (php, version) = ext.split_at(ext.len().min(3));
        [&b"phtml"[..], b"phar", b"phps"].iter().any(|e| ext.eq_ignore_ascii_case(e)) || php.eq_ignore_ascii_case(b"php") && version.iter().all(u8::is_ascii_digit)
    })
}
