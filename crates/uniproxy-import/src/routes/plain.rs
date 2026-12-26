//! What a frontend without TLS says to the clients of the sites that only a frontend with TLS has.
//! UniProxy has one set of sites for both main addresses, so each such site has to say it itself.

use uniproxy_config::model::Site;

use super::rules::rule_text;
use crate::interp::{Ctx, HttpAction, Proxy};

/// `http-request redirect scheme https` of a frontend without TLS.
pub(super) struct ToHttps {
    /// The rule without its condition.
    rule: String,
    /// It is all that the frontend does: whatever comes is sent to HTTPS.
    pub always: bool,
}

/// The redirect of `p`, if it has no TLS and sends its clients to HTTPS.
pub(super) fn to_https(p: &Proxy) -> Option<ToHttps> {
    if p.binds.is_empty() || p.binds.iter().any(|b| b.ssl) {
        return None;
    }
    let rules: Vec<_> = p.http_rules.iter().filter(|r| r.frontend).collect();
    let (at, rule) = rules.iter().enumerate().find_map(|(at, r)| match &r.action {
        HttpAction::Verbatim { response: false, text } if text.split_whitespace().take(3).eq(["redirect", "scheme", "https"]) => Some((at, text)),
        _ => None,
    })?;
    let words: Vec<&str> = rule.split_whitespace().collect();
    let end = words.iter().position(|w| matches!(*w, "if" | "unless")).unwrap_or(words.len());
    // Without TLS these always hold.
    let holds = matches!(words[end..], [] | ["unless", "{", "ssl_fc", "}"] | ["if", "!{", "ssl_fc", "}"]);
    let always = at == 0 && holds && p.uses.is_empty() && super::default_target(p).is_none();
    Some(ToHttps { rule: words[..end].join(" "), always })
}

/// Sites that were behind one of the two listeners only do not answer behind the other: a client without
/// TLS does not get at a site that is for HTTPS, nor past the rules of its frontend. `transport`: for each
/// site whether a frontend without TLS has it, whether one with TLS has, and its line.
pub(super) fn keep_apart(sites: &mut [Site], transport: &[(bool, bool, usize)], to_https: Option<&ToHttps>, cx: &mut Ctx<'_>) {
    for (site, &(plain, tls, line)) in sites.iter_mut().zip(transport) {
        let host = &site.host;
        let (rule, note) = match (plain, tls, to_https) {
            (false, true, Some(redirect)) => {
                let note = format!("сайт {host} описан только на HTTPS-фронтенде: запросы по HTTP перенаправляются на HTTPS, как на фронтенде без TLS, но без остальных его условий и правил");
                (format!("{} unless {{ ssl_fc }}", redirect.rule), (!redirect.always).then_some(note))
            }
            (false, true, None) => {
                let note = format!("сайт {host} описан только на HTTPS-фронтенде, но конфиг открывает и HTTP: добавлено правило deny unless {{ ssl_fc }}, чтобы сайт не был доступен без TLS");
                ("deny unless { ssl_fc }".to_owned(), Some(note))
            }
            (true, false, _) => {
                let note = format!("сайт {host} описан только на HTTP-фронтенде, но конфиг открывает и HTTPS: добавлено правило deny if {{ ssl_fc }}, чтобы сайт не был доступен по HTTPS");
                ("deny if { ssl_fc }".to_owned(), Some(note))
            }
            _ => continue,
        };
        if let Some(note) = note {
            cx.diags.warn(line, note);
        }
        site.http_request.insert(0, rule_text(&rule, line));
    }
}
