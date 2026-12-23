//! The `email-alert` settings of a backend: what its servers' alerts need, in the output's form.

use uniproxy_config::model::{EmailAlerts, SyslogLevel};

use crate::diag::Diags;
use crate::interp::Proxy;

/// The alerts of the servers of `p`, or `None` when it has no `email-alert`. A set that lacks
/// `mailers`, `from` or `to` does nothing in HAProxy, so it is a warning and it is dropped.
pub(super) fn of(p: &Proxy, diags: &mut Diags) -> Option<EmailAlerts> {
    let a = &p.email_alert;
    let first = a.first?;
    let (Some((mailers, line)), Some((from, _)), Some((to, _))) = (a.mailers.clone(), a.from.clone(), a.to.clone()) else {
        diags.warn(first, "email-alert не переносится: без mailers, from и to оповещения не работают, как и в HAProxy");
        return None;
    };
    Some(EmailAlerts {
        mailers,
        from,
        to: vec![to],
        level: a.level.map_or(SyslogLevel::Alert, |(level, _)| level),
        hostname: a.hostname.clone().map(|(h, _)| h),
        line,
        col: 1,
    })
}
