//! The layout of the log lines: which logger writes them and how they look. The process has one
//! layout per distinct route (see `uniproxy_config::log_routes`), and a site without settings of
//! its own shares the global one.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx;
use uniproxy_config::log_routes::{LineRoute, LogRoutes};
use uniproxy_config::model::{LogFormat, LogProfile, LogStep, ProfileLine, RuleText};
use uniproxy_rules::{LogFmt, Phase};
use uniproxy_rules::logfmt::{LogInfo, builtin};

use crate::failure_log::FailureLog;

/// How an access line is written.
pub(crate) enum Line {
    Default,
    /// With more fields, mostly none.
    Json(JsonFields),
    Format(LogFmt),
}

/// The fields that the configuration adds to the lines in JSON (`log.fields`).
#[derive(Default)]
pub struct JsonFields(Vec<(String, LogFmt)>);

impl JsonFields {
    pub fn compile(route: &LineRoute, acls: &AclSet) -> Result<JsonFields, String> {
        let one = |(name, text): &(String, RuleText)| match LogFmt::compile_log(&text.text, acls) {
            Ok(format) => Ok((name.clone(), format)),
            Err(e) => Err(format!("{}:{}:{}: log.fields: {name}: {e}", text.file, text.line, text.col)),
        };
        route.fields.iter().map(one).collect::<Result<_, _>>().map(JsonFields)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Adds the fields to `out`, as [`uniproxy_log::format_json_with`] takes them.
    pub fn render(&self, ctx: &dyn Ctx, info: &dyn LogInfo, scratch: &mut Scratch, out: &mut Vec<u8>) {
        let mut value = Vec::new();
        for (name, format) in &self.0 {
            value.clear();
            format.render_raw(ctx, info, scratch, &mut value);
            uniproxy_log::push_json_field(out, name, &value);
        }
    }

    fn formats(&self) -> impl Iterator<Item = &LogFmt> {
        self.0.iter().map(|(_, format)| format)
    }
}

/// One layout: the logger that writes it, the line, the structured data and the failure lines.
pub(crate) struct LineSpec {
    /// Index of the handle: the thread's handle with this index writes the line.
    pub handle: usize,
    /// The handles of the `loggers` lists that get the line as well (`to`).
    pub to: Vec<usize>,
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
            LogFormat::Json => Line::Json(JsonFields::compile(route, acls)?),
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
        Ok(LineSpec { handle: route.handle, to: route.to.clone(), line, sd, separate_errors, failures })
    }

    /// Whether the line or the structured data says something of the connection to the server.
    fn asks_of_server(&self) -> bool {
        let line = match &self.line {
            Line::Default => false,
            Line::Json(fields) => fields.formats().any(LogFmt::asks_of_server),
            Line::Format(f) => f.asks_of_server(),
        };
        line || self.sd.as_ref().is_some_and(LogFmt::asks_of_server)
    }

    fn counts_lines(&self) -> bool {
        let line = match &self.line {
            Line::Default => false,
            Line::Json(fields) => fields.formats().any(LogFmt::counts_lines),
            Line::Format(f) => f.counts_lines(),
        };
        line || self.sd.as_ref().is_some_and(LogFmt::counts_lines)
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
    /// The lines that each frontend has written, if some layout has `%lc`: all threads count them in one
    /// place, which nobody else shall pay for.
    pub written: Option<Box<[AtomicU64]>>,
    /// The `loggers` lists, by name, with their handles: where `do-log to` writes.
    pub loggers: Vec<(String, usize)>,
}

impl LogLayouts {
    /// The handle of a `loggers` list.
    pub(crate) fn list_handle(&self, name: &str) -> Option<usize> {
        self.loggers.iter().find(|(n, _)| n == name).map(|(_, h)| *h)
    }
}

impl LogLayouts {
    /// `hosts` are the names of the sites, by index, for the errors. Errors name the site. `frontends`: how
    /// many there are.
    pub(crate) fn of(routes: &LogRoutes, hosts: &[String], frontends: usize, separate_errors: bool, acls: &AclSet) -> Result<LogLayouts, String> {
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
        Ok(LogLayouts { sites, global, asks_of_server, written: counted.then(|| (0..frontends).map(|_| AtomicU64::new(0)).collect()), loggers: routes.loggers.clone() })
    }

    /// The layout of a request of `site`, or of the global one when no site matched it.
    pub(crate) fn for_site(&self, site: Option<usize>) -> Option<&Arc<LineSpec>> {
        match site {
            Some(i) => self.sites.get(i)?.as_ref(),
            None => self.global.as_ref(),
        }
    }
}

/// What one step of a `log_profiles` entry does: nothing (`drop`), or a line of its own (`format`).
/// Without a format the line is the site's.
pub struct ProfileOut {
    pub drop: bool,
    pub format: Option<LogFmt>,
    /// The handle of the profile's tag: its lines are written through it, and not through the line's own.
    pub handle: Option<usize>,
}

/// The step of a profile that a rule set of `phase` asks for.
fn step_of(phase: Phase) -> LogStep {
    match phase {
        Phase::Request => LogStep::HttpReq,
        Phase::Response => LogStep::HttpRes,
        Phase::AfterResponse => LogStep::HttpAfterRes,
        Phase::QuicInitial => LogStep::QuicInit,
        Phase::TcpRequestConnection => LogStep::TcpReqConn,
        Phase::TcpRequestSession => LogStep::TcpReqSess,
        Phase::TcpRequestContent => LogStep::TcpReqCont,
        Phase::TcpResponseContent => LogStep::TcpResCont,
    }
}

/// The profiles of the process, compiled, by name and then by step (see [`LogStep::index`]).
#[derive(Default)]
pub struct Profiles(HashMap<String, [Option<ProfileOut>; LogStep::ALL.len()]>);

impl Profiles {
    /// What `do-log` in a rule set of `phase` writes for `profile`: the line of its step, else the
    /// line of `any`. `None`: the site's line.
    pub fn of(&self, profile: &str, phase: Phase) -> Option<&ProfileOut> {
        let steps = self.0.get(profile)?;
        steps[step_of(phase).index()].as_ref().or(steps[LogStep::Any.index()].as_ref())
    }
}

/// `log_profiles` of the configuration, with the formats compiled. Errors name the profile.
pub fn compile_profiles(profiles: &[(String, LogProfile)], acls: &AclSet, tags: &[(String, usize)]) -> Result<Profiles, String> {
    let line = |name: &str, l: &ProfileLine| -> Result<ProfileOut, String> {
        let format = match &l.format {
            None | Some(LogFormat::Default | LogFormat::Json) => None,
            Some(LogFormat::Haproxy(text)) => {
                let text = match text.as_str() {
                    "httplog" => builtin::HTTPLOG,
                    "clf" => builtin::HTTPLOG_CLF,
                    "httpslog" => builtin::HTTPSLOG,
                    "tcplog" => builtin::TCPLOG,
                    custom => custom,
                };
                Some(LogFmt::compile_log(text, acls).map_err(|e| format!("log_profiles {name}: {e}"))?)
            }
        };
        Ok(ProfileOut { drop: l.drop, format, handle: None })
    };
    let mut out = HashMap::new();
    for (name, p) in profiles {
        let handle = tags.iter().find(|(n, _)| n == name).map(|(_, h)| *h);
        let mut steps: [Option<ProfileOut>; LogStep::ALL.len()] = Default::default();
        let own = [(LogStep::HttpReq, &p.request), (LogStep::HttpRes, &p.response), (LogStep::HttpAfterRes, &p.after_response)];
        for (step, l) in own {
            if let Some(l) = l {
                steps[step.index()] = Some(line(name, l)?);
            }
        }
        for (step, l) in &p.steps {
            steps[step.index()] = Some(line(name, l)?);
        }
        // A tagged profile's steps without a line of their own still carry the tag.
        if handle.is_some() {
            for slot in steps.iter_mut().filter(|s| s.is_none()) {
                *slot = Some(ProfileOut { drop: false, format: None, handle: None });
            }
        }
        if let Some(h) = handle {
            for out in steps.iter_mut().flatten() {
                out.handle = Some(h);
            }
        }
        out.insert(name.clone(), steps);
    }
    Ok(Profiles(out))
}
