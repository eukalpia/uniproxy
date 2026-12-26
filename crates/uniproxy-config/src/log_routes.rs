//! Where the lines of each site and TCP listener go: the writer that sends them, the tag they
//! carry, and their layout. A writer is the access output (when `access`) and the syslog targets;
//! one writer thread serves every site whose lines go to the same writer, and the tag is written
//! per line. A site or listener with nothing of its own uses the global writer, so it costs
//! nothing extra.

use crate::model::*;

/// The most distinct log handles (a writer with a tag) a configuration may have. Each one takes a
/// ring of `ring_bytes_per_thread` on every event-loop thread.
pub const MAX_LOG_HANDLES: usize = 32;

/// One writer: the access output (when `access`) and syslog targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriterSpec {
    pub access: bool,
    pub targets: Vec<RuleText>,
}

/// One handle: a writer and the syslog tag of the lines written through it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandleSpec {
    /// Index into [`LogRoutes::writers`].
    pub writer: usize,
    pub tag: String,
}

/// The handle that writes a line, and the layout of the line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineRoute {
    /// Index into [`LogRoutes::handles`].
    pub handle: usize,
    /// The handles of the `loggers` lists that the lines go to as well (`to`), with the same tag.
    pub to: Vec<usize>,
    pub format: LogFormat,
    pub error_format: LogFormat,
    pub format_sd: Option<String>,
    /// More fields of the lines in the format `json`.
    pub fields: Vec<(String, RuleText)>,
}

/// The writers and handles of the configuration, and the route of each site and TCP listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogRoutes {
    pub writers: Vec<WriterSpec>,
    pub handles: Vec<HandleSpec>,
    /// The route of a site without log settings of its own, and of requests no site matched.
    /// `None` when there is no global writer at all.
    pub global: Option<LineRoute>,
    /// By site index. `None`: the site writes no line (`no log`, or no writer to write to).
    pub sites: Vec<Option<LineRoute>>,
    /// By the index among [`Config::streams`]. A listener without settings keeps `tcp_format`.
    pub tcp: Vec<Option<LineRoute>>,
    /// The `loggers` lists, by name, with their handle under the global tag: where `do-log to`
    /// writes.
    pub loggers: Vec<(String, usize)>,
    /// The `log_profiles` with a `tag`: the handle of their lines (the global writer, under that tag).
    pub profile_tags: Vec<(String, usize)>,
}

impl Config {
    /// Every `log` target of the configuration, whoever writes to it.
    pub fn log_targets(&self) -> impl Iterator<Item = &RuleText> {
        let lists = self.loggers.iter().flat_map(|(_, targets)| targets);
        let sites = self.sites.iter().filter_map(|s| s.log.as_ref()).flat_map(|l| &l.targets);
        let tcp = self.streams().filter_map(|t| t.log.as_ref()).flat_map(|l| &l.targets);
        let spoe = self.spoe.iter().flat_map(|e| &e.log.targets);
        let forwards = self.log_forwards.iter().flat_map(|f| &f.targets);
        self.log.targets.iter().chain(lists).chain(sites).chain(tcp).chain(spoe).chain(forwards)
    }

    /// The writers and routes of the configuration. Equal writers are one writer, and equal
    /// handles are one handle. Fails with the reason when there are more than
    /// [`MAX_LOG_HANDLES`] handles.
    pub fn log_routes(&self) -> Result<LogRoutes, String> {
        let log = &self.log;
        let global_writer = WriterSpec { access: !matches!(log.access, AccessLog::Off), targets: log.targets.clone() };
        let mut writers: Vec<WriterSpec> = Vec::new();
        let mut handles: Vec<HandleSpec> = Vec::new();
        // Equal by text: the position of a target in the file does not make another writer.
        let same_writer = |a: &WriterSpec, b: &WriterSpec| a.access == b.access && a.targets.len() == b.targets.len() && a.targets.iter().zip(&b.targets).all(|(x, y)| x.text == y.text);
        let mut intern = |writer: WriterSpec, tag: String| -> Result<Option<usize>, String> {
            if !writer.access && writer.targets.is_empty() {
                return Ok(None);
            }
            let w = match writers.iter().position(|x| same_writer(x, &writer)) {
                Some(i) => i,
                None => {
                    writers.push(writer);
                    writers.len() - 1
                }
            };
            let spec = HandleSpec { writer: w, tag };
            if let Some(h) = handles.iter().position(|x| *x == spec) {
                return Ok(Some(h));
            }
            if handles.len() == MAX_LOG_HANDLES {
                return Err(format!(
                    "log: больше {MAX_LOG_HANDLES} разных журналов. Отдельный журнал даёт каждое сочетание targets и tag у сайтов и TCP-слушателей: у него свой буфер на каждый поток, поэтому их число ограничено. Формат отдельного журнала не даёт"
                ));
            }
            handles.push(spec);
            Ok(Some(handles.len() - 1))
        };
        let global_tag = log.tag.clone();
        // The handle of each list, for `to` and `do-log to`: a list is one writer under one tag.
        let list_of = |name: &str| self.loggers.iter().find(|(n, _)| n == name).map(|(_, t)| WriterSpec { access: false, targets: t.clone() });
        let lists = |names: &[RuleText], tag: &str, intern: &mut dyn FnMut(WriterSpec, String) -> Result<Option<usize>, String>| -> Result<Vec<usize>, String> {
            let mut out = Vec::new();
            for n in names {
                // An unknown name is an error of the configuration check, not a silent drop.
                let Some(writer) = list_of(&n.text) else { continue };
                if let Some(h) = intern(writer, tag.to_string())?
                    && !out.contains(&h)
                {
                    out.push(h);
                }
            }
            Ok(out)
        };
        let mut global_to = lists(&log.to, &global_tag, &mut intern)?;
        let mut global_main = intern(global_writer.clone(), global_tag.clone())?;
        // Without a writer of its own, the first list takes the place of the main handle.
        if global_main.is_none() && !global_to.is_empty() {
            global_main = Some(global_to.remove(0));
        }
        let global = global_main.map(|handle| LineRoute {
            handle,
            to: global_to,
            format: log.format.clone(),
            error_format: log.error_format.clone(),
            format_sd: log.format_sd.clone(),
            fields: log.fields.clone(),
        });
        // The `loggers` handles that `do-log to` uses, under the global tag.
        let mut loggers = Vec::new();
        for (name, _) in &self.loggers {
            if let Some(h) = lists(&[RuleText { text: name.clone(), file: String::new(), line: 0, col: 0 }], &global_tag, &mut intern)?.first() {
                loggers.push((name.clone(), *h));
            }
        }
        let mut route = |own: Option<&SiteLog>, tcp: bool| -> Result<Option<LineRoute>, String> {
            let Some(own) = own else {
                // Without settings of its own a TCP listener keeps `tcp_format`.
                return Ok(global.clone().map(|g| if tcp { LineRoute { format: log.tcp_format.clone(), ..g } } else { g }));
            };
            if own.off {
                return Ok(None);
            }
            let (writer, tag) = writer_of(own, &global_writer, &global_tag);
            let mut to = lists(&own.to, &tag, &mut intern)?;
            let main = intern(writer, tag)?;
            let handle = match main {
                Some(h) => h,
                None if !to.is_empty() => to.remove(0),
                None => return Ok(None),
            };
            let format = match &own.format {
                Some(f) if tcp => tcp_layout(f),
                Some(f) => f.clone(),
                None if tcp => log.tcp_format.clone(),
                None => log.format.clone(),
            };
            Ok(Some(LineRoute {
                handle,
                to,
                format,
                error_format: own.error_format.clone().unwrap_or_else(|| log.error_format.clone()),
                format_sd: own.format_sd.clone().or_else(|| log.format_sd.clone()),
                fields: log.fields.iter().filter(|(name, _)| !own.fields.iter().any(|(own, _)| own == name)).chain(&own.fields).cloned().collect(),
            }))
        };
        let sites = self.sites.iter().map(|s| route(s.log.as_ref(), false)).collect::<Result<Vec<_>, _>>()?;
        // `log: false` on a TCP listener is the same as `no log`.
        let tcp = self
            .streams()
            .map(|t| if t.logging.on { route(t.log.as_ref(), true) } else { Ok(None) })
            .collect::<Result<Vec<_>, _>>()?;
        // A profile's tag is a handle of its own, written through the global writer.
        let mut profile_tags = Vec::new();
        for (name, profile) in &self.log_profiles {
            let Some(tag) = &profile.tag else { continue };
            if let Some(h) = intern(global_writer.clone(), tag.clone())? {
                profile_tags.push((name.clone(), h));
            }
        }
        Ok(LogRoutes { writers, handles, global, sites, tcp, loggers, profile_tags })
    }
}

/// The layout of a TCP listener's own `format`: `httplog` and `httpslog` become `tcplog` as in
/// HAProxy; a log-format string stays as written.
pub fn tcp_layout(format: &LogFormat) -> LogFormat {
    match format {
        LogFormat::Haproxy(text) if text == "httplog" || text == "httpslog" => LogFormat::Haproxy("tcplog".into()),
        other => other.clone(),
    }
}

/// The writer and the tag of a site or listener that has settings of its own:
/// 1. no targets of its own: the global writer, with its own tag (if it has one);
/// 2. own targets with `global`: the global writer and its access output, plus the own targets;
/// 3. own targets without `global`: only the own targets; the access output and the global
///    targets are not used for this site.
fn writer_of(own: &SiteLog, global: &WriterSpec, global_tag: &str) -> (WriterSpec, String) {
    let tag = own.tag.clone().unwrap_or_else(|| global_tag.to_string());
    let writer = if own.targets.is_empty() {
        global.clone()
    } else if own.global {
        WriterSpec { access: global.access, targets: global.targets.iter().chain(&own.targets).cloned().collect() }
    } else {
        WriterSpec { access: false, targets: own.targets.clone() }
    };
    (writer, tag)
}
