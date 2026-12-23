//! Directive `email-alert`: where the e-mails about the state of a proxy's servers go.

use uniproxy_config::model::SyslogLevel;

use super::{Ctx, Proxy};
use crate::sections::{Directive, Kind};
use uniproxy_config::value;

/// The `email-alert` settings of a proxy, each with the line that set it: a later line wins, as
/// in HAProxy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EmailAlertLines {
    pub mailers: Option<(String, usize)>,
    pub from: Option<(String, usize)>,
    pub to: Option<(String, usize)>,
    pub level: Option<(SyslogLevel, usize)>,
    pub hostname: Option<(String, usize)>,
    /// The first `email-alert` line: where a warning about the whole set is given.
    pub first: Option<usize>,
}

/// `email-alert from|to|mailers|level|myhostname <value>`.
pub(super) fn email_alert(p: &mut Proxy, d: &Directive, cx: &mut Ctx<'_>, inherited: bool) {
    let line = d.line;
    if p.kind == Kind::Frontend && !inherited {
        cx.diags.warn(line, "email-alert во frontend не переносится: письма идут о серверах бэкенда, задайте его в бэкенде");
    }
    let [key, arg] = &d.words[1..] else {
        // Words split at spaces: an address with a space in it is several words.
        cx.diags.error(line, "email-alert: нужны параметр и одно значение без пробелов");
        return;
    };
    let (key, text) = (key.text.as_str(), arg.text.as_str());
    let a = &mut p.email_alert;
    a.first.get_or_insert(line);
    match key {
        "mailers" if valid_name(text) => a.mailers = Some((text.to_string(), line)),
        "mailers" => cx.diags.error(line, format!("email-alert mailers: неверное имя секции \"{text}\"")),
        "from" | "to" => match value::parse_mail_address(text) {
            Ok(addr) if key == "from" => a.from = Some((addr, line)),
            Ok(addr) => a.to = Some((addr, line)),
            Err(e) => cx.diags.error(line, format!("email-alert {key}: {}", e.message)),
        },
        "level" => match value::parse_syslog_level(text) {
            Ok(l) => a.level = Some((l, line)),
            Err(e) => cx.diags.error(line, format!("email-alert level: {}", e.message)),
        },
        "myhostname" => match value::parse_mail_hostname(text) {
            Ok(h) => a.hostname = Some((h, line)),
            Err(e) => cx.diags.error(line, format!("email-alert myhostname: {}", e.message)),
        },
        other => cx.diags.error(line, format!("email-alert: неизвестный параметр \"{other}\"")),
    }
}

/// A name of a `mailers` section, as the configuration takes it.
pub(crate) fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}
