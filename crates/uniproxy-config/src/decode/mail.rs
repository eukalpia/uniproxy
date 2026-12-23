//! `mailers` sections and `alerts` blocks: where the e-mails about servers go.

use std::time::Duration;

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::{Kind, Node};
use crate::value;

use super::util::{block, fields, get, string_list, text, typed, valid_ident};

const MAILERS_KEYS: &[&str] = &["servers", "timeout"];
pub(super) const ALERT_KEYS: &[&str] = &["mailers", "from", "to", "level", "hostname"];

/// Most recipients of one alert.
const MAX_RECIPIENTS: usize = 32;
/// Time for a dialogue with a mail server when `timeout` is not set (HAProxy `timeout mail`).
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// The keys of an `alerts` block as written. A route's block is merged over its site's, key by
/// key, as HAProxy's `defaults` are.
#[derive(Debug, Clone, Default)]
pub(super) struct AlertsPatch {
    /// The name, and where it was written.
    pub mailers: Option<(String, Pos)>,
    pub from: Option<String>,
    pub to: Option<Vec<String>>,
    pub level: Option<SyslogLevel>,
    pub hostname: Option<String>,
    /// Where the block is.
    pub at: Option<Pos>,
}

impl AlertsPatch {
    fn is_empty(&self) -> bool {
        self.mailers.is_none() && self.from.is_none() && self.to.is_none() && self.level.is_none() && self.hostname.is_none()
    }

    /// `over` wins where it is set.
    pub(super) fn over(&self, over: &AlertsPatch) -> AlertsPatch {
        AlertsPatch {
            mailers: over.mailers.clone().or_else(|| self.mailers.clone()),
            from: over.from.clone().or_else(|| self.from.clone()),
            to: over.to.clone().or_else(|| self.to.clone()),
            level: over.level.or(self.level),
            hostname: over.hostname.clone().or_else(|| self.hostname.clone()),
            at: over.at.or(self.at),
        }
    }
}

/// `mailers: { <имя>: { servers: [адрес...], timeout } }`.
pub(super) fn decode_mailers(d: &mut Diags, node: &Node) -> Vec<MailersDef> {
    let Some(sections) = block(d, node) else { return Vec::new() };
    let mut out: Vec<MailersDef> = Vec::new();
    for s in sections {
        if !valid_ident(&s.key) {
            d.err(s.key_pos, format!("неверное имя секции mailers \"{}\"", s.key), Some("буквы, цифры, _ - . (до 64)".into()));
            continue;
        }
        if out.iter().any(|m| m.name == s.key) {
            d.err(s.key_pos, format!("секция mailers \"{}\" уже объявлена", s.key), None);
            continue;
        }
        let Some(f) = fields(d, &s.value, MAILERS_KEYS) else { continue };
        let servers = match get(f, "servers") {
            Some(e) => decode_servers(d, &e.value),
            None => {
                d.err(s.key_pos, format!("у mailers \"{}\" нет servers", s.key), None);
                None
            }
        };
        let timeout = match get(f, "timeout") {
            Some(e) => typed(d, &e.value, value::parse_duration),
            None => Some(DEFAULT_TIMEOUT),
        };
        if let (Some(servers), Some(timeout)) = (servers, timeout) {
            out.push(MailersDef { name: s.key.clone(), servers, timeout });
        }
    }
    out
}

/// The SMTP servers of a `mailers` section: `host:port` or `[ipv6]:port`, names as for backends.
fn decode_servers(d: &mut Diags, node: &Node) -> Option<Vec<Address>> {
    let items = string_list(d, node, "servers")?;
    let mut out = Vec::with_capacity(items.len());
    for (item, pos) in items {
        match value::parse_address(&item) {
            Ok(a @ (Address::Ip(_) | Address::Name { .. })) => out.push(a),
            Ok(_) => {
                d.err(pos, format!("сервер почты \"{item}\" должен быть адресом host:port"), None);
                return None;
            }
            Err(e) => {
                d.err(pos, e.message, e.hint);
                return None;
            }
        }
    }
    Some(out)
}

/// The `alerts` block of a site, a route or a TCP listener, as written.
pub(super) fn decode_alerts(d: &mut Diags, node: &Node) -> Option<AlertsPatch> {
    let entries = fields(d, node, ALERT_KEYS)?;
    let mut patch = AlertsPatch { at: Some(node.pos), ..AlertsPatch::default() };
    let mut ok = true;
    if let Some(e) = get(entries, "mailers") {
        match text(d, &e.value) {
            Some(name) if valid_ident(name) => patch.mailers = Some((name.to_string(), e.value.pos)),
            Some(name) => {
                d.err(e.value.pos, format!("неверное имя секции mailers \"{name}\""), None);
                ok = false;
            }
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "from") {
        match typed(d, &e.value, value::parse_mail_address) {
            Some(a) => patch.from = Some(a),
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "to") {
        match recipients(d, &e.value) {
            Some(list) => patch.to = Some(list),
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "level") {
        match typed(d, &e.value, value::parse_syslog_level) {
            Some(l) => patch.level = Some(l),
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "hostname") {
        match typed(d, &e.value, value::parse_mail_hostname) {
            Some(h) => patch.hostname = Some(h),
            None => ok = false,
        }
    }
    ok.then_some(patch)
}

/// `to:` takes one address or a list of them.
fn recipients(d: &mut Diags, node: &Node) -> Option<Vec<String>> {
    let items: Vec<(String, Pos)> = match &node.kind {
        Kind::Scalar { .. } => vec![(text(d, node)?.to_string(), node.pos)],
        _ => string_list(d, node, "to")?,
    };
    if items.len() > MAX_RECIPIENTS {
        d.err(node.pos, format!("получателей не больше {MAX_RECIPIENTS}"), None);
        return None;
    }
    let mut out = Vec::with_capacity(items.len());
    for (item, pos) in items {
        match value::parse_mail_address(&item) {
            Ok(a) => out.push(a),
            Err(e) => {
                d.err(pos, e.message, e.hint);
                return None;
            }
        }
    }
    Some(out)
}

/// The alerts of a proxy: `own` over `inherited` (the site's). Nothing set: no alerts. Some set
/// but `mailers`, `from` or `to` missing: an error, as it is a mistake that silences the alerts.
pub(super) fn complete(d: &mut Diags, own: &AlertsPatch, inherited: &AlertsPatch) -> Option<Option<EmailAlerts>> {
    let merged = inherited.over(own);
    if merged.is_empty() {
        return Some(None);
    }
    let at = own.at.or(inherited.at).unwrap_or(Pos { line: 1, col: 1 });
    let mut missing = Vec::new();
    if merged.mailers.is_none() {
        missing.push("mailers");
    }
    if merged.from.is_none() {
        missing.push("from");
    }
    if merged.to.is_none() {
        missing.push("to");
    }
    if !missing.is_empty() {
        d.err(at, format!("в alerts нет {}", missing.join(", ")), Some("без mailers, from и to оповещения не работают".into()));
        return None;
    }
    let (Some((mailers, pos)), Some(from), Some(to)) = (merged.mailers, merged.from, merged.to) else {
        return None;
    };
    Some(Some(EmailAlerts {
        mailers,
        from,
        to,
        level: merged.level.unwrap_or(SyslogLevel::Alert),
        hostname: merged.hostname,
        line: pos.line,
        col: pos.col,
    }))
}

/// Errors for `alerts` that name a `mailers` section which is not declared.
pub(super) fn check_references<'a>(d: &mut Diags, mailers: &[MailersDef], used: impl Iterator<Item = &'a EmailAlerts>) {
    for a in used {
        if !mailers.iter().any(|m| m.name == a.mailers) {
            d.err(Pos { line: a.line, col: a.col }, format!("нет секции mailers \"{}\"", a.mailers), None);
        }
    }
}
