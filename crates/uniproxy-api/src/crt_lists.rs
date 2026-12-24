//! The crt-list lines of the listeners, for `show|add|del ssl crt-list` and `show ssl sni`
//! (management.txt). The embedding runtime keeps the lines and changes them.

/// One row of `show ssl sni`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniLine {
    /// `https/<file>:<line>`: where the line is.
    pub frontend: String,
    /// The name, or `*` for a default line.
    pub sni: String,
    /// The negative filters of the line, or `-`.
    pub negative: String,
    pub kind: String,
    pub filename: String,
    pub not_after: String,
    pub not_before: String,
}

pub trait CrtListFiles {
    /// The crt-list files that the configuration names, in order.
    fn files(&self) -> Vec<String>;

    /// The lines of a file; with `numbered`, `<file>:<number>` in place of the certificate.
    fn lines(&self, file: &str, numbered: bool) -> Option<Vec<String>>;

    /// `add ssl crt-list <file> <line>`: the reply, or the error.
    fn add(&mut self, file: &str, line: &str) -> Result<String, String>;

    /// `del ssl crt-list <file> <certfile[:line]>`: the reply, or the error.
    fn del(&mut self, file: &str, spec: &str) -> Result<String, String>;

    /// Every name that the lines give, for `show ssl sni`.
    fn sni(&self) -> Vec<SniLine>;
}
