//! FastCGI: applications (HAProxy `fcgi-app`) and the use of one by a route (`use-fcgi-app`). Those that
//! speak uwsgi or SCGI are described in the same way.

use super::route::NamedText;

/// What the servers of an application speak.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AppProtocol {
    #[default]
    Fastcgi,
    /// The modifiers of a uwsgi request: 0 and 0 is one for WSGI.
    Uwsgi { modifier1: u8, modifier2: u8 },
    Scgi,
}

/// The protocol that the scheme of a server names: `uwsgi://host:port`, `scgi+unix:/path`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppScheme {
    Uwsgi,
    Scgi,
}

impl AppScheme {
    /// The scheme, and the key of a route with the rest.
    pub fn name(self) -> &'static str {
        match self {
            AppScheme::Uwsgi => "uwsgi",
            AppScheme::Scgi => "scgi",
        }
    }
}

/// A FastCGI application: where its files are and what is sent to it (HAProxy `fcgi-app`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FastcgiApp {
    pub protocol: AppProtocol,
    /// Where a uwsgi or SCGI application is mounted: `/app`, which is its `SCRIPT_NAME`.
    pub mount: Option<String>,
    /// Document root on the application's host. Required for FastCGI; the others have none.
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

impl FastcgiUse {
    /// Whether the servers speak FastCGI, and not uwsgi or SCGI.
    pub fn is_fastcgi(&self) -> bool {
        !matches!(&self.source, FastcgiSource::Inline(app) if app.protocol != AppProtocol::Fastcgi)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FastcgiSource {
    /// `fastcgi: <name>`: an entry of `fastcgi_apps`.
    Named(String),
    /// `fastcgi: { docroot: ... }`: the short form for a single site.
    Inline(FastcgiApp),
}
