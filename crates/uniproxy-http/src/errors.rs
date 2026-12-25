//! Error pages: the responses UniProxy generates itself.
//!
//! Every such response goes through [`ErrorStore`] (or [`Pages`], which names a site). A page
//! is, in order: the site's own `errorfile` / `errorloc` entry for the status, the entry the
//! site imported from an `http_errors` section, then HAProxy's built-in page for the status
//! ([`builtin`], byte-exact from `http_err_msgs`). A status HAProxy has no page for is answered
//! with the 500 page, as HAProxy's `http_get_status_idx` does. 505 has a page of ours: HAProxy
//! never says it, we do to a client that asks in an unknown version, and a 500 would look like
//! a fault of the proxy.
//!
//! An `errorfile` is a complete HTTP response read at start-up and checked by
//! [`check_errorfile`]: a status line, a head that parses, a `Content-Length` that equals the
//! body, no `Transfer-Encoding`, and at most [`MAX_ERRORFILE`] bytes. A file that fails the check
//! stops the start-up (it is not truncated, as HAProxy does).

mod builtin;

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use uniproxy_config::model::{Config, ErrorAction, ERROR_CODES};
use uniproxy_h1::{Header, Limits, Status, parse_response};
use uniproxy_rules::ErrorPage;

/// Largest `errorfile`: HAProxy's default `tune.bufsize`, 16 KiB.
pub const MAX_ERRORFILE: usize = 16 * 1024;

/// Most header fields an error file may carry.
const MAX_ERRORFILE_HEADERS: usize = 128;

/// The status a page is looked up by: `status` itself when there is a page for it, else 500.
pub fn map_status(status: u16) -> u16 {
    if ERROR_CODES.contains(&status) || status == 505 { status } else { 500 }
}

/// The built-in response for `status` (after [`map_status`]): HAProxy's, byte-exact, but for 505.
pub fn builtin(status: u16) -> &'static [u8] {
    let code = map_status(status);
    builtin::PAGES
        .iter()
        .find(|(c, _)| *c == code)
        .map(|(_, page)| *page)
        .expect("map_status names only codes that have a built-in page")
}

/// Checks the bytes of an `errorfile`. Never panics, whatever the input.
pub fn check_errorfile(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() > MAX_ERRORFILE {
        return Err(format!("{} bytes, more than the {MAX_ERRORFILE} allowed", bytes.len()));
    }
    if !(bytes.starts_with(b"HTTP/1.1 ") || bytes.starts_with(b"HTTP/1.0 ")) {
        return Err("the status line must start with HTTP/1.1 or HTTP/1.0".into());
    }
    let mut hs = [Header::default(); MAX_ERRORFILE_HEADERS];
    let (resp, head_len) = match parse_response(bytes, &Limits::default(), &mut hs) {
        Ok(Status::Complete { value, head_len }) => (value, head_len),
        Ok(Status::Partial) => return Err("the response head is not complete".into()),
        Err(_) => return Err("the response head is not valid HTTP".into()),
    };
    let mut length = None;
    for h in resp.headers {
        if h.name.eq_ignore_ascii_case(b"transfer-encoding") {
            return Err("Transfer-Encoding is not allowed: give a Content-Length".into());
        }
        if h.name.eq_ignore_ascii_case(b"content-length") {
            if length.is_some() {
                return Err("more than one Content-Length".into());
            }
            let n = std::str::from_utf8(h.value).ok().and_then(|v| v.parse::<usize>().ok());
            match n {
                Some(n) => length = Some(n),
                None => return Err("Content-Length is not a number".into()),
            }
        }
    }
    let body = bytes.len() - head_len;
    match length {
        None => Err("a Content-Length header is required".into()),
        Some(n) if n != body => Err(format!("Content-Length is {n} but the body is {body} bytes")),
        Some(_) => Ok(()),
    }
}

/// One replacement page.
#[derive(Clone, Debug)]
pub enum Entry {
    /// A checked `errorfile`: the complete response.
    File(Arc<[u8]>),
    /// `errorloc` / `errorloc303`: a redirect to `url`.
    Loc { code: u16, url: String },
}

/// The replacement pages of one scope (a site, or a named `http_errors` section).
#[derive(Clone, Debug, Default)]
pub struct ErrorSet {
    entries: Vec<(u16, Entry)>,
}

impl ErrorSet {
    /// Sets the page for `code`, replacing any earlier one (the later declaration wins).
    pub fn insert(&mut self, code: u16, entry: Entry) {
        match self.entries.iter_mut().find(|(c, _)| *c == code) {
            Some(slot) => slot.1 = entry,
            None => self.entries.push((code, entry)),
        }
    }

    pub fn get(&self, code: u16) -> Option<&Entry> {
        self.entries.iter().find(|(c, _)| *c == code).map(|(_, e)| e)
    }

    /// The response for a status the proxy generates: `extra` headers are added and `close`
    /// adds `Connection: close` (unless the page has its own `Connection` header).
    pub fn render(&self, status: u16, extra: &[(&str, &str)], close: bool) -> Vec<u8> {
        let code = map_status(status);
        match self.get(code) {
            Some(Entry::File(bytes)) => finish(bytes, extra, close),
            Some(Entry::Loc { code, url }) => finish(&redirect(*code, url), extra, close),
            None => finish(builtin(code), extra, close),
        }
    }
}

/// The 302 / 303 response of `errorloc` / `errorloc303` (HAProxy `http_parse_errorloc`).
fn redirect(code: u16, url: &str) -> Vec<u8> {
    let reason = if code == 303 { "See Other" } else { "Found" };
    format!("HTTP/1.1 {code} {reason}\r\nCache-Control: no-cache\r\nContent-length: 0\r\nLocation: {url}\r\n\r\n")
        .into_bytes()
}

/// `page` with `extra` header lines and optionally `Connection: close` added before the
/// blank line. With no extras and `close` false, the page is returned byte for byte.
fn finish(page: &[u8], extra: &[(&str, &str)], close: bool) -> Vec<u8> {
    let Some(end) = find(page, b"\r\n\r\n") else {
        return page.to_vec();
    };
    let head = &page[..end];
    let add_close = close && !has_header(head, b"connection");
    if extra.is_empty() && !add_close {
        return page.to_vec();
    }
    let mut out = Vec::with_capacity(page.len() + 64);
    out.extend_from_slice(&page[..end + 2]);
    for (n, v) in extra {
        out.extend_from_slice(n.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if add_close {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    out.extend_from_slice(&page[end + 2..]);
    out
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Does the head (status line included) carry a header named `name`?
fn has_header(head: &[u8], name: &[u8]) -> bool {
    head.split(|&b| b == b'\n').skip(1).any(|line| {
        line.iter().position(|&b| b == b':').is_some_and(|i| line[..i].trim_ascii().eq_ignore_ascii_case(name))
    })
}

/// Reads and checks one `errorfile`, at most `MAX_ERRORFILE + 1` bytes from the file.
pub fn load_errorfile(path: &Path) -> Result<Arc<[u8]>, String> {
    let shown = path.display();
    let file = std::fs::File::open(path).map_err(|e| format!("errorfile {shown}: {e}"))?;
    let mut bytes = Vec::new();
    file.take(MAX_ERRORFILE as u64 + 1).read_to_end(&mut bytes).map_err(|e| format!("errorfile {shown}: {e}"))?;
    check_errorfile(&bytes).map_err(|e| format!("errorfile {shown}: {e}"))?;
    Ok(Arc::from(bytes))
}

/// The error pages of a whole configuration, loaded once at start-up and shared by all threads.
#[derive(Debug, Default)]
pub struct ErrorStore {
    /// Per site (by site index): the site's pages over the built-ins.
    sites: Vec<Arc<ErrorSet>>,
    /// Named `http_errors` sections, for `deny ... errorfiles <name>`.
    sections: HashMap<String, Arc<ErrorSet>>,
    /// `errorfile` paths named by rules, as written in the rule.
    files: HashMap<String, Arc<[u8]>>,
    /// The empty set: every status gets the built-in page.
    builtins: ErrorSet,
}

impl ErrorStore {
    /// Loads every file the configuration names. All problems are returned at once.
    pub fn build(config: &Config, config_dir: Option<&Path>, rule_pages: &[ErrorPage]) -> Result<ErrorStore, Vec<String>> {
        let mut errors = Vec::new();
        let mut sections = HashMap::new();
        for s in &config.http_errors {
            let set = build_set(&s.entries, config_dir, &mut errors);
            sections.insert(s.name.clone(), Arc::new(set));
        }
        let mut sites = Vec::with_capacity(config.sites.len());
        for site in &config.sites {
            let mut set = match &site.errorfiles {
                Some(name) => sections.get(name).map(|s| (**s).clone()).unwrap_or_default(),
                None => ErrorSet::default(),
            };
            for (code, entry) in build_set(&site.errors, config_dir, &mut errors).entries {
                set.insert(code, entry);
            }
            sites.push(Arc::new(set));
        }
        let mut files = HashMap::new();
        for page in rule_pages {
            match page {
                ErrorPage::File(p) => {
                    if !files.contains_key(p) {
                        match load_errorfile(&resolve_path(Path::new(p), config_dir)) {
                            Ok(bytes) => {
                                files.insert(p.clone(), bytes);
                            }
                            Err(msg) => errors.push(msg),
                        }
                    }
                }
                ErrorPage::Named(name) if !sections.contains_key(name) => {
                    errors.push(format!("errorfiles {name}: no http_errors section of that name"));
                }
                _ => {}
            }
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        Ok(ErrorStore { sites, sections, files, builtins: ErrorSet::default() })
    }

    /// The page set of a site (by index), or the built-ins for `None`.
    pub fn set_for(&self, site: Option<usize>) -> Option<&ErrorSet> {
        site.and_then(|i| self.sites.get(i)).map(|s| &**s)
    }

    /// The response for a status the proxy generates itself, for `site` (`None`: before routing).
    pub fn generated(&self, site: Option<usize>, status: u16, extra: &[(&str, &str)], close: bool) -> Vec<u8> {
        self.set_for(site).unwrap_or(&self.builtins).render(status, extra, close)
    }

    /// The response of a `deny` / `return` / `tarpit` rule of `site` that names an error page.
    pub fn rule_reply(&self, site: Option<usize>, page: &ErrorPage, status: u16, close: bool) -> Vec<u8> {
        match page {
            ErrorPage::Default => self.generated(site, status, &[], close),
            ErrorPage::File(p) => match self.files.get(p) {
                Some(bytes) => finish(bytes, &[], close),
                None => self.generated(site, status, &[], close),
            },
            ErrorPage::Named(name) => match self.sections.get(name) {
                Some(set) => set.render(status, &[], close),
                None => self.generated(site, status, &[], close),
            },
        }
    }
}

/// A file named in a configuration or rule: relative paths are read from the config directory.
fn resolve_path(p: &Path, config_dir: Option<&Path>) -> PathBuf {
    match config_dir {
        Some(dir) if p.is_relative() => dir.join(p),
        _ => p.to_path_buf(),
    }
}

/// The pages of one scope: each `errorfile` / `errorloc` entry, loaded or checked.
fn build_set(entries: &[uniproxy_config::model::ErrorEntry], config_dir: Option<&Path>, errors: &mut Vec<String>) -> ErrorSet {
    let mut set = ErrorSet::default();
    for e in entries {
        match &e.action {
            ErrorAction::File(p) => match load_errorfile(&resolve_path(p, config_dir)) {
                Ok(bytes) => set.insert(e.code, Entry::File(bytes)),
                Err(msg) => errors.push(msg),
            },
            ErrorAction::Loc { url, code } => set.insert(e.code, Entry::Loc { code: *code, url: url.clone() }),
            ErrorAction::Text { content_type, body, headers } => match text_page(e.code, content_type, body, headers) {
                Ok(bytes) => set.insert(e.code, Entry::File(bytes.into())),
                Err(msg) => errors.push(msg),
            },
        }
    }
    set
}

/// The response of an `http-error` page: the status line HAProxy uses for the code, then the
/// content type, the length, the headers of the rule and the body. It is checked as an errorfile.
fn text_page(code: u16, content_type: &str, body: &str, headers: &[(String, String)]) -> Result<Vec<u8>, String> {
    let reason = std::str::from_utf8(builtin(code).split(|&b| b == b'\n').next().unwrap_or(b""))
        .ok()
        .and_then(|line| line.trim_end().splitn(3, ' ').nth(2))
        .unwrap_or("");
    let mut out = format!("HTTP/1.1 {code} {reason}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\n", body.len());
    for (name, value) in headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str("connection: close\r\n\r\n");
    out.push_str(body);
    check_errorfile(out.as_bytes()).map_err(|e| format!("http-error {code}: {e}"))?;
    Ok(out.into_bytes())
}
