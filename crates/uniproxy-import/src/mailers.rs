//! Sections `mailers NAME` (HAProxy `mailers`): the SMTP servers that e-mail alerts go to, and the
//! check that every `email-alert` names one of them.

use std::time::Duration;

use uniproxy_config::model::{Action, Address, MailersDef};
use uniproxy_config::value;

use crate::diag::Diags;
use crate::interp::email_alert::valid_name;
use crate::routes::Built;
use crate::sections::{Directive, Kind, Section};
use crate::time;

/// Time for a dialogue with a mail server, when `timeout mail` is not given (HAProxy's 10 s).
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// The `mailers` sections, in order. A section without a `mailer` is dropped with a warning, as
/// HAProxy drops it: an alert that names it is then an error.
pub fn build(sections: &[Section], diags: &mut Diags) -> Vec<MailersDef> {
    let mut out = Vec::new();
    for s in sections.iter().filter(|s| s.kind == Kind::Mailers) {
        let Some(name) = s.name.clone() else {
            diags.error(s.line, "секция mailers без имени");
            continue;
        };
        if !valid_name(&name) {
            diags.error(s.line, format!("неверное имя секции mailers \"{name}\""));
            continue;
        }
        let mut servers = Vec::new();
        let mut timeout = DEFAULT_TIMEOUT;
        for d in &s.body {
            directive(d, &mut servers, &mut timeout, diags);
        }
        if servers.is_empty() {
            diags.warn(s.line, format!("секция mailers \"{name}\" без mailer: пропущена"));
            continue;
        }
        out.push(MailersDef { name, servers, timeout });
    }
    out
}

/// `mailer NAME ADDR` and `timeout mail TIME`. The name of a mailer is only for HAProxy's messages.
fn directive(d: &Directive, servers: &mut Vec<Address>, timeout: &mut Duration, diags: &mut Diags) {
    let kw = d.words[0].text.as_str();
    match (kw, &d.words[1..]) {
        ("mailer", [_, addr]) => match value::parse_address(&addr.text) {
            Ok(a @ (Address::Ip(_) | Address::Name { .. })) => servers.push(a),
            Ok(_) => diags.error(d.line, format!("mailer: адрес \"{}\" должен быть host:port", addr.text)),
            Err(e) => diags.error(d.line, format!("mailer: {}", e.message)),
        },
        ("mailer", _) => diags.error(d.line, "mailer: нужны имя и адрес ip:port"),
        ("timeout", [what, time]) if what.text == "mail" => match time::parse_ms(&time.text) {
            Ok(0) => diags.error(d.line, "timeout mail: время должно быть больше нуля"),
            Ok(ms) => *timeout = Duration::from_millis(ms),
            Err(e) => diags.error(d.line, format!("timeout mail: {e}")),
        },
        _ => diags.error(d.line, format!("директива \"{kw}\" в секции mailers не поддерживается")),
    }
}

/// Every `email-alert` that names a `mailers` section which is not there is an error. The line
/// of the alert is the one that named it.
pub fn check_refs(built: &Built, diags: &mut Diags) {
    let proxies = built.sites.iter().flat_map(|s| &s.routes).filter_map(|r| match &r.action {
        Action::Proxy(p) => p.alerts.as_ref(),
        Action::Redirect(_) => None,
    });
    for a in proxies.chain(built.tcp.iter().filter_map(|l| l.alerts.as_ref())) {
        if !built.mailers.iter().any(|m| m.name == a.mailers) {
            diags.error(a.line, format!("секция mailers \"{}\" не найдена", a.mailers));
        }
    }
}
