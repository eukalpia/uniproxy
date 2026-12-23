//! `healthcheck NAME` sections (HAProxy 12.9) and the `healthcheck NAME` of a server. A section
//! becomes a check of `checks`; a server that names it is checked by it.

use super::health_more::rules;
use crate::interp::{interpret, Check, Ctx, Proxy};
use crate::sections::{Directive, Kind, Section};
use uniproxy_config::model::HealthCheck;

/// A section of the configuration, as the servers name it.
pub struct NamedCheck {
    pub section: String,
    /// The name in our configuration: the section's name when our names take it.
    pub name: String,
    pub check: HealthCheck,
}

/// Reads the sections. Their names are unique, and a name that our configuration does not take
/// is changed, with a warning.
pub fn build(sections: &[Section], cx: &mut Ctx<'_>) -> Vec<NamedCheck> {
    let mut out: Vec<NamedCheck> = Vec::new();
    for s in sections.iter().filter(|s| s.kind == Kind::Healthcheck) {
        let Some(section) = s.name.clone() else {
            cx.diags.error(s.line, "healthcheck: нужно имя секции");
            continue;
        };
        if out.iter().any(|n| n.section == section) {
            cx.diags.error(s.line, format!("healthcheck \"{section}\" уже описан"));
            continue;
        }
        let body: Vec<&Directive> = s.body.iter().collect();
        let p = interpret(Kind::Healthcheck, Some(section.clone()), s.line, &body, 0, cx);
        let Some(check) = of_section(&p, cx) else { continue };
        let Some(name) = our_name(&section, s.line, cx) else { continue };
        if out.iter().any(|n| n.name == name) {
            cx.diags.error(s.line, format!("healthcheck \"{section}\": имя \"{name}\" уже занято другой проверкой"));
            continue;
        }
        out.push(NamedCheck { section, name, check });
    }
    out
}

/// The check that a section describes. Without `type` it is an error: HAProxy has none then.
fn of_section(p: &Proxy, cx: &mut Ctx<'_>) -> Option<HealthCheck> {
    let mut hc = HealthCheck::default();
    match &p.check {
        Some(Check::Http { method, uri, .. }) => {
            hc.path = Some(uri.clone().unwrap_or_else(|| "/".to_string()));
            hc.method = method.clone().unwrap_or_else(|| "OPTIONS".to_string());
        }
        Some(Check::Wire { kind, .. }) => {
            hc.kind = kind.clone();
            hc.path = None;
        }
        Some(Check::Tcp { .. }) => hc = HealthCheck::tcp(),
        None => {
            cx.diags.error(p.line, "healthcheck: нет директивы type");
            return None;
        }
    }
    rules(&mut hc, p, &[], cx);
    Some(hc)
}

/// The name in `checks`: characters that the configuration does not take become `_`. HAProxy
/// allows `:`, and a section named `off` would be read as "no check".
fn our_name(section: &str, line: usize, cx: &mut Ctx<'_>) -> Option<String> {
    let mut name: String = section
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') { c } else { '_' })
        .collect();
    if name == "off" {
        name.push('_');
    }
    if name.len() > 64 {
        cx.diags.error(line, format!("healthcheck \"{section}\": имя длиннее 64 символов"));
        return None;
    }
    if name != section {
        cx.diags.warn(line, format!("healthcheck \"{section}\": в UniProxy проверка называется \"{name}\""));
    }
    Some(name)
}

/// Each server that names a section gets its check. A name that no section has is an error at
/// the server's line.
pub fn resolve(proxies: &mut [Proxy], named: &[NamedCheck], cx: &mut Ctx<'_>) {
    for s in proxies.iter_mut().flat_map(|p| p.servers.iter_mut()) {
        let Some(r) = s.params.named_check.as_mut() else { continue };
        match named.iter().find(|n| n.section == r.section) {
            Some(n) => r.resolved = Some((n.name.clone(), n.check.clone())),
            None => cx.diags.error(r.line, format!("healthcheck \"{}\" не описан в конфигурации", r.section)),
        }
    }
}
