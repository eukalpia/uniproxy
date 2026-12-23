//! Access log and the process connection limit. The format and tag are one value per process:
//! the first one is taken, with a warning about the others. Log targets come from global only.
use super::rules::rule_text;
use crate::interp::{Ctx, GlobalOpts, Mode, Proxy};
use uniproxy_config::model::{AccessLog, LogConfig, LogFormat};

pub(super) struct LogOut {
    pub log: LogConfig,
    pub max_connections: Option<u32>,
}

pub(super) fn build(proxies: &[Proxy], g: &GlobalOpts, cx: &mut Ctx<'_>) -> LogOut {
    let mut format: Option<(String, usize)> = None;
    let mut tcp_format: Option<(String, usize)> = None;
    let mut tag: Option<(String, usize)> = g.tag.clone();
    // Only what accepts connections writes to the log.
    for p in proxies.iter().filter(|p| !p.binds.is_empty()) {
        if let Some((f, line)) = &p.logs.format {
            match (p.mode, f.as_str()) {
                (Mode::Http, f) => same(&mut format, f, *line, "формат журнала", cx),
                // HAProxy does the same, with a warning of its own.
                (Mode::Tcp, "httplog" | "httpslog") => same(&mut tcp_format, "tcplog", *line, "формат журнала TCP", cx),
                (Mode::Tcp, f) => same(&mut tcp_format, f, *line, "формат журнала TCP", cx),
            }
        }
        if let Some((t, line)) = &p.logs.tag {
            same(&mut tag, t, *line, "log-tag", cx);
        }
    }
    let targets: Vec<_> = g.targets.iter().map(|(t, line)| rule_text(t, *line)).collect();
    let access = if targets.is_empty() { AccessLog::Stdout } else { AccessLog::Off };
    let format = format.map_or(LogFormat::Default, |(f, _)| LogFormat::Haproxy(f));
    LogOut {
        log: LogConfig {
            access,
            tcp_format: tcp_format.map_or_else(|| format.for_tcp(), |(f, _)| LogFormat::Haproxy(f)),
            format,
            tag: tag.map_or_else(|| "uniproxy".to_string(), |(t, _)| t),
            targets,
            separate_errors: proxies.iter().any(|p| !p.binds.is_empty() && p.logs.separate_errors),
        },
        max_connections: g.maxconn.map(|(n, _)| n),
    }
}

fn same(slot: &mut Option<(String, usize)>, value: &str, line: usize, what: &str, cx: &mut Ctx<'_>) {
    match slot {
        None => *slot = Some((value.to_string(), line)),
        Some((first, first_line)) if first != value => {
            cx.diags.warn(line, format!("{what} \"{value}\" не переносится: журнал UniProxy один на процесс, взято значение из строки {first_line}"));
        }
        Some(_) => {}
    }
}
