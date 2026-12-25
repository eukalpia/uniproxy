//! The layout of the log lines: which logger writes them and how they look. The process has one
//! layout per distinct route (see `uniproxy_config::log_routes`), and a site without settings of
//! its own shares the global one.

use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use uniproxy_acl::cond::AclSet;
use uniproxy_config::log_routes::{LineRoute, LogRoutes};
use uniproxy_config::model::LogFormat;
use uniproxy_rules::LogFmt;
use uniproxy_rules::logfmt::builtin;

use crate::failure_log::FailureLog;

/// How an access line is written.
pub(crate) enum Line {
    Default,
    Json,
    Format(LogFmt),
}

/// One layout: the logger that writes it, the line, the structured data and the failure lines.
pub(crate) struct LineSpec {
    /// Index of the handle: the thread's handle with this index writes the line.
    pub handle: usize,
    pub line: Line,
    /// `format_sd` of the route, compiled. `None` when it is not set.
    pub sd: Option<LogFmt>,
    /// `log.separate_errors`: lines about something that went wrong have the level `err`.
    pub separate_errors: bool,
    pub failures: FailureLog,
}

impl LineSpec {
    fn compile(route: &LineRoute, separate_errors: bool, acls: &AclSet) -> Result<LineSpec, String> {
        let line = match &route.format {
            LogFormat::Default => Line::Default,
            LogFormat::Json => Line::Json,
            LogFormat::Haproxy(text) => {
                let text = match text.as_str() {
                    "httplog" => builtin::HTTPLOG,
                    "clf" => builtin::HTTPLOG_CLF,
                    "httpslog" => builtin::HTTPSLOG,
                    "tcplog" => builtin::TCPLOG,
                    custom => custom,
                };
                Line::Format(LogFmt::compile_log(text, acls).map_err(|e| format!("log.format: {e}"))?)
            }
        };
        let sd = route.format_sd.as_deref().map(|t| LogFmt::compile_sd(t, acls).map_err(|e| format!("log.format_sd: {e}"))).transpose()?;
        let failures = FailureLog::of(&route.error_format, route.format_sd.as_deref(), separate_errors, acls)?;
        Ok(LineSpec { handle: route.handle, line, sd, separate_errors, failures })
    }

    /// Whether the line or the structured data says something of the connection to the server.
    fn asks_of_server(&self) -> bool {
        matches!(&self.line, Line::Format(f) if f.asks_of_server()) || self.sd.as_ref().is_some_and(LogFmt::asks_of_server)
    }

    fn counts_lines(&self) -> bool {
        let line = match &self.line {
            Line::Format(f) => Some(f),
            Line::Default | Line::Json => None,
        };
        line.into_iter().chain(&self.sd).any(LogFmt::counts_lines)
    }
}

/// The layouts of the process.
pub(crate) struct LogLayouts {
    /// By site index. `None`: the site writes no line.
    pub sites: Vec<Option<Arc<LineSpec>>>,
    /// Requests no site matched, and connections that failed before a request.
    pub global: Option<Arc<LineSpec>>,
    /// Some layout asks of the connection to the server, so the request must keep it.
    pub asks_of_server: bool,
    /// The lines that each frontend has written (plain HTTP, HTTPS), if some layout has `%lc`: all threads
    /// count them in one place, which nobody else shall pay for.
    pub written: Option<[AtomicU64; 2]>,
}

impl LogLayouts {
    /// `hosts` are the names of the sites, by index, for the errors. Errors name the site.
    pub(crate) fn of(routes: &LogRoutes, hosts: &[String], separate_errors: bool, acls: &AclSet) -> Result<LogLayouts, String> {
        // Routes are compared once: sites with the same settings share one compiled layout.
        let mut made: Vec<(LineRoute, Arc<LineSpec>)> = Vec::new();
        let mut layout = |route: &LineRoute| -> Result<Arc<LineSpec>, String> {
            if let Some((_, spec)) = made.iter().find(|(r, _)| r == route) {
                return Ok(spec.clone());
            }
            let spec = Arc::new(LineSpec::compile(route, separate_errors, acls)?);
            made.push((route.clone(), spec.clone()));
            Ok(spec)
        };
        let mut sites = Vec::with_capacity(routes.sites.len());
        for (i, route) in routes.sites.iter().enumerate() {
            let spec = match route {
                Some(r) => Some(layout(r).map_err(|e| format!("sites.{}: {e}", hosts.get(i).map_or("?", String::as_str)))?),
                None => None,
            };
            sites.push(spec);
        }
        let global = routes.global.as_ref().map(&mut layout).transpose()?;
        let asks_of_server = made.iter().any(|(_, s)| s.asks_of_server());
        let counted = made.iter().any(|(_, s)| s.counts_lines());
        Ok(LogLayouts { sites, global, asks_of_server, written: counted.then(Default::default) })
    }

    /// The layout of a request of `site`, or of the global one when no site matched it.
    pub(crate) fn for_site(&self, site: Option<usize>) -> Option<&Arc<LineSpec>> {
        match site {
            Some(i) => self.sites.get(i)?.as_ref(),
            None => self.global.as_ref(),
        }
    }
}
