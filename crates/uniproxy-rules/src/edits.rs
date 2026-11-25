//! What the rules have changed so far, and the overlay that lets later conditions and formats
//! see those changes (HAProxy applies actions immediately, so a rule after `set-header` sees
//! the new header).
//!
//! [`Edits`] holds the state. Header lists are copied from the original message on the first
//! header action, after which they are the authority; before that the original message is
//! used. [`EditedCtx`] presents original plus edits as a [`Ctx`].

use std::fmt;

use uniproxy_acl::ctx::Ctx;
use uniproxy_acl::sample::Sample;

/// A header field as name and value bytes.
pub type Header = (Vec<u8>, Vec<u8>);

/// A log level set by `set-log-level` (configuration.txt 4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Emerg,
    Alert,
    Crit,
    Err,
    Warning,
    Notice,
    Info,
    Debug,
    Silent,
}

impl LogLevel {
    pub fn from_name(name: &str) -> Option<LogLevel> {
        Some(match name {
            "emerg" => LogLevel::Emerg,
            "alert" => LogLevel::Alert,
            "crit" => LogLevel::Crit,
            "err" => LogLevel::Err,
            "warning" => LogLevel::Warning,
            "notice" => LogLevel::Notice,
            "info" => LogLevel::Info,
            "debug" => LogLevel::Debug,
            "silent" => LogLevel::Silent,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            LogLevel::Emerg => "emerg",
            LogLevel::Alert => "alert",
            LogLevel::Crit => "crit",
            LogLevel::Err => "err",
            LogLevel::Warning => "warning",
            LogLevel::Notice => "notice",
            LogLevel::Info => "info",
            LogLevel::Debug => "debug",
            LogLevel::Silent => "silent",
        }
    }
}

/// The changes made by a rule set, in the order they were made.
#[derive(Clone, Default)]
pub struct Edits {
    req_headers: Option<Vec<Header>>,
    res_headers: Option<Vec<Header>>,
    uri: Option<Vec<u8>>,
    method: Option<Vec<u8>>,
    status: Option<u16>,
    reason: Option<String>,
    /// Variables set or unset by this evaluation. `None` is an unset variable.
    vars: Vec<(String, Option<Sample<'static>>)>,
    log_level: Option<LogLevel>,
    captures: Vec<Vec<u8>>,
}

impl fmt::Debug for Edits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Edits")
            .field("req_headers", &self.req_headers)
            .field("res_headers", &self.res_headers)
            .field("uri", &self.uri)
            .field("method", &self.method)
            .field("status", &self.status)
            .field("reason", &self.reason)
            .field("vars", &self.vars)
            .field("log_level", &self.log_level)
            .field("captures", &self.captures)
            .finish()
    }
}

impl Edits {
    /// The request header list after the edits, or `None` when no header action changed it.
    pub fn request_headers(&self) -> Option<&[Header]> {
        self.req_headers.as_deref()
    }

    /// The response header list after the edits, or `None` when unchanged.
    pub fn response_headers(&self) -> Option<&[Header]> {
        self.res_headers.as_deref()
    }

    /// The request target after `set-path`, `set-query`, `set-uri`, `replace-*`, or `None`.
    pub fn uri(&self) -> Option<&[u8]> {
        self.uri.as_deref()
    }

    /// The method after `set-method`, or `None`.
    pub fn method(&self) -> Option<&[u8]> {
        self.method.as_deref()
    }

    /// The status code after `set-status`, or `None`.
    pub fn status(&self) -> Option<u16> {
        self.status
    }

    /// The reason text given with `set-status ... reason`, or `None` for the default.
    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    pub fn log_level(&self) -> Option<LogLevel> {
        self.log_level
    }

    /// Values stored by `capture`, in order, each cut to its `len`.
    pub fn captures(&self) -> &[Vec<u8>] {
        &self.captures
    }

    /// A variable as set by this evaluation. `None` if it was not set here or was unset.
    pub fn var(&self, name: &str) -> Option<&Sample<'static>> {
        self.vars
            .iter()
            .find(|(n, _)| n == name)
            .and_then(|(_, v)| v.as_ref())
    }

    /// Every variable this evaluation touched: `Some` for a set value, `None` for an unset one.
    pub fn vars(&self) -> impl Iterator<Item = (&str, Option<&Sample<'static>>)> {
        self.vars.iter().map(|(n, v)| (n.as_str(), v.as_ref()))
    }

    /// Whether the variable has an entry here, set or unset.
    pub(crate) fn has_var_entry(&self, name: &str) -> bool {
        self.vars.iter().any(|(n, _)| n == name)
    }

    /// The header list of the message the phase edits, copied from `base` on first use.
    pub(crate) fn headers_mut(&mut self, response: bool, base: &dyn Ctx) -> &mut Vec<Header> {
        let slot = if response {
            &mut self.res_headers
        } else {
            &mut self.req_headers
        };
        slot.get_or_insert_with(|| {
            if response {
                collect(base.res_header_count(), |i| base.res_header(i))
            } else {
                collect(base.req_header_count(), |i| base.req_header(i))
            }
        })
    }

    pub(crate) fn set_uri(&mut self, uri: Vec<u8>) {
        self.uri = Some(uri);
    }

    pub(crate) fn set_method(&mut self, method: Vec<u8>) {
        self.method = Some(method);
    }

    pub(crate) fn set_status(&mut self, status: u16, reason: Option<String>) {
        self.status = Some(status);
        self.reason = reason;
    }

    pub(crate) fn set_log_level(&mut self, level: LogLevel) {
        self.log_level = Some(level);
    }

    pub(crate) fn set_var(&mut self, name: &str, value: Option<Sample<'static>>) {
        match self.vars.iter_mut().find(|(n, _)| n == name) {
            Some(entry) => entry.1 = value,
            None => self.vars.push((name.to_owned(), value)),
        }
    }

    pub(crate) fn push_capture(&mut self, value: Vec<u8>) {
        self.captures.push(value);
    }
}

fn collect<'c>(count: usize, get: impl Fn(usize) -> Option<(&'c [u8], &'c [u8])>) -> Vec<Header> {
    (0..count)
        .filter_map(|i| get(i).map(|(n, v)| (n.to_vec(), v.to_vec())))
        .collect()
}

/// The original context with the edits laid over it.
pub struct EditedCtx<'a> {
    base: &'a dyn Ctx,
    edits: &'a Edits,
}

impl<'a> EditedCtx<'a> {
    pub fn new(base: &'a dyn Ctx, edits: &'a Edits) -> Self {
        EditedCtx { base, edits }
    }
}

impl Ctx for EditedCtx<'_> {
    fn src(&self) -> Option<std::net::SocketAddr> {
        self.base.src()
    }
    fn dst(&self) -> Option<std::net::SocketAddr> {
        self.base.dst()
    }
    fn http_auth(&self, userlist: &str) -> Option<&str> {
        self.base.http_auth(userlist)
    }
    fn http_auth_groups(&self, userlist: &str, f: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        self.base.http_auth_groups(userlist, f)
    }
    fn counter(&self, name: &str, arg: Option<&str>) -> Option<i64> {
        self.base.counter(name, arg)
    }
    fn ssl_fc(&self) -> bool {
        self.base.ssl_fc()
    }
    fn ssl_sni(&self) -> Option<&[u8]> {
        self.base.ssl_sni()
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.base.alpn()
    }
    fn method(&self) -> Option<&[u8]> {
        match &self.edits.method {
            Some(m) => Some(m.as_slice()),
            None => self.base.method(),
        }
    }
    fn url(&self) -> Option<&[u8]> {
        match &self.edits.uri {
            Some(u) => Some(u.as_slice()),
            None => self.base.url(),
        }
    }
    fn http_version(&self) -> Option<&[u8]> {
        self.base.http_version()
    }
    fn req_header_count(&self) -> usize {
        match &self.edits.req_headers {
            Some(h) => h.len(),
            None => self.base.req_header_count(),
        }
    }
    fn req_header(&self, i: usize) -> Option<(&[u8], &[u8])> {
        match &self.edits.req_headers {
            Some(h) => h.get(i).map(|(n, v)| (n.as_slice(), v.as_slice())),
            None => self.base.req_header(i),
        }
    }
    fn req_body(&self) -> Option<&[u8]> {
        self.base.req_body()
    }
    fn status(&self) -> Option<u16> {
        self.edits.status.or_else(|| self.base.status())
    }
    fn res_header_count(&self) -> usize {
        match &self.edits.res_headers {
            Some(h) => h.len(),
            None => self.base.res_header_count(),
        }
    }
    fn res_header(&self, i: usize) -> Option<(&[u8], &[u8])> {
        match &self.edits.res_headers {
            Some(h) => h.get(i).map(|(n, v)| (n.as_slice(), v.as_slice())),
            None => self.base.res_header(i),
        }
    }
    fn var(&self, name: &str) -> Option<Sample<'_>> {
        match self.edits.vars.iter().find(|(n, _)| n == name) {
            Some((_, Some(v))) => Some(v.clone()),
            Some((_, None)) => None,
            None => self.base.var(name),
        }
    }
}
