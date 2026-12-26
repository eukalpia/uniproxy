//! Access log and the process connection limit. The whole configuration keeps the global `log`
//! block; each frontend's own log lines, layout and tag become the settings of its sites or TCP
//! listeners (see `site_log`). Log targets of the global section are the ones of `log global`.
use super::rules::rule_text;
use crate::interp::{Ctx, GlobalOpts, Proxy};
use uniproxy_config::model::{AccessLog, LogConfig, LogFormat, Site, SiteLog, TcpListener};

pub(super) struct LogOut {
    pub log: LogConfig,
    pub max_connections: Option<u32>,
}

pub(super) fn build(proxies: &[Proxy], g: &GlobalOpts) -> LogOut {
    let targets: Vec<_> = g.targets.iter().map(|(t, line)| rule_text(t, *line)).collect();
    let access = if targets.is_empty() { AccessLog::Stdout } else { AccessLog::Off };
    LogOut {
        log: LogConfig {
            fields: Vec::new(),
            access,
            format: LogFormat::Default,
            tcp_format: LogFormat::Default,
            error_format: LogFormat::Default,
            format_sd: None,
            tag: g.tag.as_ref().map_or_else(|| "uniproxy".to_string(), |(t, _)| t.clone()),
            targets,
            send_hostname: g.send_hostname.clone().map_or_else(Default::default, |(h, _)| h),
            separate_errors: proxies.iter().any(|p| !p.binds.is_empty() && p.logs.separate_errors),
            to: g.to.iter().map(|(t, line)| rule_text(t, *line)).collect(),
        },
        max_connections: g.maxconn.map(|(n, _)| n),
    }
}

/// The log settings of a frontend (HAProxy `log`, `no log`, `log-format`, `log-tag`, ...). A
/// frontend without log lines writes nothing, as in HAProxy. `None` only when it says nothing
/// about its log at all, which is the same as `log global`.
pub(super) fn site_log(p: &Proxy, g: &GlobalOpts, cx: &mut Ctx<'_>) -> Option<SiteLog> {
    let l = &p.logs;
    if !l.on {
        return Some(SiteLog { off: true, ..SiteLog::default() });
    }
    if let Some((_, line)) = &l.format_sd {
        // log-format-sd only shapes lines of an rfc5424 target: without one it does nothing.
        let rfc5424 = |t: &str| t.split_whitespace().skip_while(|w| *w != "format").nth(1) == Some("rfc5424");
        let inherits = l.global || l.targets.is_empty();
        let any = l.targets.iter().any(|(t, _)| rfc5424(t)) || (inherits && g.targets.iter().any(|(t, _)| rfc5424(t)));
        if !any {
            cx.diags.warn(*line, "log-format-sd не переносится: ни одна цель log не пишет в формате rfc5424, и в HAProxy эта строка ни на что не влияет");
        }
    }
    let error_format = l.error_format.as_ref().map(|(f, _)| match f.as_str() {
        "default" => LogFormat::Default,
        "json" => LogFormat::Json,
        text => LogFormat::Haproxy(text.to_string()),
    });
    Some(SiteLog {
        fields: Vec::new(),
        off: false,
        global: l.global,
        targets: l.targets.iter().map(|(t, line)| rule_text(t, *line)).collect(),
        tag: l.tag.as_ref().map(|(t, _)| t.clone()),
        format: l.format.as_ref().map(|(f, _)| LogFormat::Haproxy(f.clone())),
        error_format,
        format_sd: l.format_sd.as_ref().map(|(f, _)| f.clone()),
        to: l.to.iter().map(|(t, line)| rule_text(t, *line)).collect(),
    })
}

/// Moves the settings that every site and TCP listener shares into the top-level `log` block, as
/// they were written there before per-site settings. A site or listener keeps only what differs.
/// Settings with targets of their own, and a `no log` anywhere, stay where they are.
pub(super) fn hoist(log: &mut LogConfig, sites: &mut [Site], tcp: &mut [TcpListener]) {
    let entries: Vec<&Option<SiteLog>> = sites.iter().map(|s| &s.log).chain(tcp.iter().map(|t| &t.log)).collect();
    if entries.is_empty() {
        return;
    }
    let plain = |l: &SiteLog| !l.off && l.targets.is_empty() && l.tag.is_none() && l.format.is_none() && l.error_format.is_none() && l.format_sd.is_none();
    let shared = |l: &SiteLog| SiteLog { global: false, ..l.clone() };
    let mut common: Option<SiteLog> = None;
    for e in &entries {
        // A site without settings writes like `log global`, which is what `plain` means.
        let this = match e {
            None => SiteLog::default(),
            Some(l) => l.clone(),
        };
        if this.off || !this.targets.is_empty() {
            return;
        }
        match &common {
            None => common = Some(shared(&this)),
            Some(c) if *c == shared(&this) => {}
            Some(_) => return,
        }
    }
    let Some(common) = common else { return };
    // `log to` names lists of the sites' own: they stay with each site, which is what they name.
    if !common.to.is_empty() {
        return;
    }
    // An rfc5424 target is needed for format_sd, and it may be in one frontend only: keep it there.
    if common.format_sd.is_some() {
        return;
    }
    if !plain(&common) {
        if let Some(tag) = &common.tag {
            log.tag = tag.clone();
        }
        if let Some(format) = &common.format {
            log.format = format.clone();
            log.tcp_format = uniproxy_config::log_routes::tcp_layout(format);
        }
        if let Some(error) = &common.error_format {
            log.error_format = error.clone();
        }
    }
    for s in sites.iter_mut() {
        s.log = None;
    }
    for t in tcp.iter_mut() {
        t.log = None;
    }
}
