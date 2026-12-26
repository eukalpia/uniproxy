//! Routes to FastCGI applications, PHP-FPM above all (HAProxy `fcgi-app`).
//!
//! [`App`] is an application as the configuration describes it. While a request is decided it
//! settles what the application is told about it ([`Asked`]). A [`Call`] then carries the request
//! over a connection, and looks like an HTTP/1 connection to the exchange.

mod call;
mod stderr;

use std::net::SocketAddr;
use std::sync::Arc;

use regex::bytes::{Regex, RegexBuilder};
use uniproxy_acl::cond::{AclSet, Condition};
use uniproxy_acl::conv::Scratch;
use uniproxy_config::model::FastcgiApp;
use uniproxy_fcgi::{Application, Header, HttpVersion, PathSplit, RequestId, decode_path, is_value, write_params};
use uniproxy_h1::Version;
use uniproxy_rules::LogFmt;
use uniproxy_rules::logfmt::RuleInfo;

pub(crate) use call::Call;

use crate::client_conn::Speaks;
use crate::ctx::ReqCtx;
use crate::head::split_target;

/// An application, compiled.
pub(crate) struct App {
    /// What the log calls it.
    name: String,
    docroot: Vec<u8>,
    index: Vec<u8>,
    path_info: Option<Regex>,
    log_stderr: bool,
    keep_conn: bool,
    pass_header: Vec<(String, Option<Condition>)>,
    set_param: Vec<(String, LogFmt, Option<Condition>)>,
}

/// What an application is told about a request beyond its head.
pub(crate) struct Asked {
    app: Arc<App>,
    /// The path without escapes, and where the script and the path info are in it.
    path: Vec<u8>,
    split: Option<PathSplit>,
    /// The entries of `pass_header` that hold.
    pass: Vec<usize>,
    /// The entries of `set_param` that hold, with their values.
    set: Vec<(usize, Vec<u8>)>,
    client: Option<SocketAddr>,
    server: Option<SocketAddr>,
    https: bool,
    version: HttpVersion,
    user: Option<String>,
}

impl App {
    /// Compiles `app`. Its ACLs are its own: `acls` has none of the site's.
    pub(crate) fn compile(name: &str, app: &FastcgiApp, mut acls: AclSet, errors: &mut Vec<String>) -> Option<Arc<App>> {
        let known = errors.len();
        let mut wrong = |what: &str, e: String| errors.push(format!("fastcgi {name}: {what}: {e}"));
        for a in &app.acls {
            if let Err(e) = acls.add_line(&format!("acl {} {}", a.name, a.body.text)) {
                wrong(&format!("acl {}", a.name), e.message);
            }
        }
        let mut condition = |of: &str, text: &Option<String>| -> Option<Condition> {
            acls.condition(text.as_deref()?).map_err(|e| wrong(of, e.message)).ok()
        };
        let pass_header = app.pass_header.iter().map(|h| (h.name.clone(), condition(&h.name, &h.cond))).collect();
        let conditions: Vec<_> = app.set_param.iter().map(|p| condition(&p.name, &p.cond)).collect();
        let mut set_param = Vec::with_capacity(conditions.len());
        for (p, cond) in app.set_param.iter().zip(conditions) {
            match LogFmt::compile(&p.value, &acls, false) {
                Ok(value) => set_param.push((p.name.clone(), value, cond)),
                Err(e) => wrong(&p.name, e.to_string()),
            }
        }
        let path_info = app.path_info.as_deref().and_then(|re| path_regex(re).map_err(|e| wrong("path_info", e.to_string())).ok());
        (errors.len() == known).then(|| {
            Arc::new(App {
                name: name.to_string(),
                docroot: app.docroot.clone().into_bytes(),
                index: app.index.clone().unwrap_or_default().into_bytes(),
                path_info,
                log_stderr: app.log_stderr,
                keep_conn: app.keep_conn,
                pass_header,
                set_param,
            })
        })
    }

    /// What the application is told about the request of `ctx`. `https`: the client itself speaks
    /// it; `user`: whose password has been checked. `None`: the request has a path or a value that
    /// must not get there.
    pub(crate) fn asked(self: &Arc<App>, ctx: &ReqCtx<'_>, https: bool, user: Option<String>, scratch: &mut Scratch) -> Option<Asked> {
        let holds = |cond: &Option<Condition>, scratch: &mut Scratch| cond.as_ref().is_none_or(|c| c.eval(ctx, scratch));
        let target = split_target(ctx.req.target).1;
        let mut path = Vec::new();
        decode_path(uniproxy_fcgi::split_target(&target).0, &mut path).ok()?;
        let pass = (0..self.pass_header.len()).filter(|&i| holds(&self.pass_header[i].1, scratch)).collect();
        let mut set = Vec::new();
        for (i, (name, format, cond)) in self.set_param.iter().enumerate() {
            if holds(cond, scratch) {
                let mut value = Vec::new();
                format.render(ctx, &RuleInfo(ctx), scratch, &mut value);
                if !is_value(&value) {
                    return None;
                }
                if !value.is_empty()
                    && (name.eq_ignore_ascii_case("SCRIPT_NAME") || name.eq_ignore_ascii_case("PATH_INFO"))
                    && uniproxy_fcgi::check_decoded(&value).is_err()
                {
                    return None;
                }
                set.push((i, value));
            }
        }
        Some(Asked {
            app: self.clone(),
            split: self.path_info.as_ref().and_then(|re| split_path(re, &path)),
            path,
            pass,
            set,
            client: ctx.conn.peer.inet(),
            server: ctx.conn.local.and_then(uniproxy_addr::Addr::inet),
            https,
            version: match (ctx.speaks, ctx.req.version) {
                (Speaks::Http2, _) => HttpVersion::Http2,
                (Speaks::Http3, _) => HttpVersion::Http3,
                (Speaks::Http1, Version::Http10) => HttpVersion::Http10,
                (Speaks::Http1, Version::Http11) => HttpVersion::Http11,
            },
            user,
        })
    }
}

impl Asked {
    /// Writes down, for the key of the cache, what the application is told of the address and of the script beside the
    /// request itself: the port, and those of `set_param` that are about them.
    pub(crate) fn tell_address(&self, to: &mut Vec<u8>) {
        const ABOUT: [&str; 14] = [
            "SERVER_NAME", "SERVER_PORT", "HTTPS", "REQUEST_SCHEME", "HTTP_HOST", "REQUEST_URI", "REQUEST_METHOD", "QUERY_STRING", "DOCUMENT_ROOT",
            "DOCUMENT_URI", "SCRIPT_NAME", "SCRIPT_FILENAME", "PATH_INFO", "PATH_TRANSLATED",
        ];
        if let Some(server) = self.server {
            to.extend_from_slice(format!("\nport {}", server.port()).as_bytes());
        }
        for (i, value) in &self.set {
            let name = self.app.set_param[*i].0.as_str();
            if ABOUT.iter().any(|about| name.eq_ignore_ascii_case(about)) {
                to.extend_from_slice(format!("\n{i} ").as_bytes());
                to.extend_from_slice(value);
            }
        }
    }

    /// Appends the PARAMS of the request with this method, target, fields and size of body.
    fn write(&self, out: &mut Vec<u8>, method: &[u8], target: &[u8], headers: &[Header<'_>], length: u64) -> Result<(), uniproxy_fcgi::FcgiError> {
        let app = &self.app;
        let pass: Vec<&[u8]> = self.pass.iter().map(|&i| app.pass_header[i].0.as_bytes()).collect();
        let extra: Vec<(&[u8], &[u8])> = self.set.iter().map(|(i, v)| (app.set_param[*i].0.as_bytes(), v.as_slice())).collect();
        let request = uniproxy_fcgi::Request {
            method,
            target,
            version: self.version,
            headers,
            client: self.client,
            server: self.server,
            tls: self.https,
            content_length: length,
            remote_user: self.user.as_deref().map(str::as_bytes),
            path: &self.path,
            split: self.split.clone(),
            extra: &extra,
        };
        write_params(out, RequestId::ONE, &Application { docroot: &app.docroot, index: &app.index, pass_headers: &pass }, &request)
    }
}

/// `path_info` for paths of any bytes. Only an expression with letters beyond ASCII in a class
/// needs them to be UTF-8.
fn path_regex(re: &str) -> Result<Regex, regex::Error> {
    RegexBuilder::new(re).unicode(false).build().or_else(|_| Regex::new(re))
}

/// The script and the path info; `None` when the whole path is the script.
fn split_path(re: &Regex, path: &[u8]) -> Option<PathSplit> {
    let found = re.captures(path)?;
    Some(PathSplit { script: found.get(1)?.range(), info: found.get(2).map(|m| m.range()) })
}

#[cfg(test)]
impl App {
    pub(super) fn for_test() -> App {
        App {
            name: "test".to_owned(),
            docroot: b"/srv".to_vec(),
            index: Vec::new(),
            path_info: None,
            log_stderr: false,
            keep_conn: true,
            pass_header: Vec::new(),
            set_param: Vec::new(),
        }
    }
}

#[cfg(test)]
impl Asked {
    pub(super) fn for_test(app: Arc<App>) -> Asked {
        Asked {
            app,
            path: b"/index".to_vec(),
            split: None,
            pass: Vec::new(),
            set: Vec::new(),
            client: None,
            server: None,
            https: false,
            version: HttpVersion::Http11,
            user: None,
        }
    }
}
