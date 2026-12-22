//! Access log and the process connection limit. The format and tag are one value per process:
//! the first one is taken, with a warning about the others. Log targets come from global only.
use super::rules::rule_text;
use crate::interp::{Ctx, GlobalOpts, Proxy};
use uniproxy_config::model::{AccessLog, LogConfig, LogFormat};

pub(super) struct LogOut {
    pub log: LogConfig,
    pub max_connections: Option<u32>,
}

pub(super) fn build(proxies: &[Proxy], g: &GlobalOpts, cx: &mut Ctx<'_>) -> LogOut {
    let mut format: Option<(String, usize)> = None;
    let mut tag: Option<(String, usize)> = g.tag.clone();
    // Only what accepts connections writes to the log.
    for p in proxies.iter().filter(|p| !p.binds.is_empty()) {
        if let Some((f, line)) = &p.logs.format {
            same(&mut format, f, *line, "формат журнала", cx);
        }
        if let Some((t, line)) = &p.logs.tag {
            same(&mut tag, t, *line, "log-tag", cx);
        }
    }
    let targets: Vec<_> = g.targets.iter().map(|(t, line)| rule_text(t, *line)).collect();
    let access = if targets.is_empty() { AccessLog::Stdout } else { AccessLog::Off };
    LogOut {
        log: LogConfig {
            access,
            format: format.map_or(LogFormat::Default, |(f, _)| log_format(f)),
            tag: tag.map_or_else(|| "uniproxy".to_string(), |(t, _)| t),
            targets,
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

fn log_format(f: String) -> LogFormat {
    LogFormat::Haproxy(f)
}
