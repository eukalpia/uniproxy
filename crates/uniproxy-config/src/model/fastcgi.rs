//! FastCGI: applications (HAProxy `fcgi-app`) and the use of one by a route (`use-fcgi-app`).

use super::route::NamedText;

/// A FastCGI application: where its files are and what is sent to it (HAProxy `fcgi-app`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastcgiApp {
    /// Document root on the application's host. Required.
    pub docroot: String,
    /// Appended to a script name that ends with `/`.
    pub index: Option<String>,
    /// Regex on the decoded path: group 1 is the script name, group 2 the path info.
    pub path_info: Option<String>,
    /// Lines the application writes to STDERR go to the log.
    pub log_stderr: bool,
    /// Headers passed although they are hidden by default.
    pub pass_header: Vec<PassHeader>,
    /// Parameters set or replaced, in order. The value is a log-format string.
    pub set_param: Vec<SetParam>,
    /// ACLs for the conditions of this application. Other sections cannot use them.
    pub acls: Vec<NamedText>,
    /// The connection to the application stays open for the next request (`option keep-conn`).
    pub keep_conn: bool,
}

/// `pass_header`: a request header that is passed to the application, optionally under a condition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassHeader {
    pub name: String,
    /// `if ...` or `unless ...`
    pub cond: Option<String>,
}

/// `set_param`: a parameter with a value in log-format syntax, optionally under a condition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetParam {
    pub name: String,
    pub value: String,
    /// `if ...` or `unless ...`
    pub cond: Option<String>,
}

/// An application with its name (a key of `fastcgi_apps`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastcgiAppDef {
    pub name: String,
    pub app: FastcgiApp,
    pub line: usize,
    pub col: usize,
}

/// What a route uses: a named application, or one declared where it is used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastcgiUse {
    pub source: FastcgiSource,
    pub line: usize,
    pub col: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FastcgiSource {
    /// `fastcgi: <name>`: an entry of `fastcgi_apps`.
    Named(String),
    /// `fastcgi: { docroot: ... }`: the short form for a single site.
    Inline(FastcgiApp),
}
