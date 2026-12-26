//! What a frontend without TLS says to the clients of the sites that only a frontend with TLS has.
//! UniProxy has one set of sites for both main addresses, so each such site has to say it itself.

use std::collections::HashSet;

use uniproxy_config::model::{RuleText, Site};

use super::rules::{add_acls, rule_text, that_end_with_themselves, with_condition};
use super::validate::validate_more;
use crate::interp::{Ctx, HttpAction, Proxy};

/// `http-request redirect scheme https` of a frontend without TLS.
pub(super) struct ToHttps<'a> {
    front: &'a Proxy,
    /// The rule without its condition.
    rule: String,
    /// It is all that the frontend does: whatever comes is sent to HTTPS.
    pub always: bool,
    /// The rules that clients meet there on their way, when some of them refuse or count clients.
    before: Vec<RuleText>,
    /// The redirect has a condition that not all clients without TLS fulfil.
    limited: bool,
}

/// Actions that turn clients away, or count them so that others can.
fn protects(rule: &str) -> bool {
    let action = rule.split_whitespace().next().unwrap_or("");
    matches!(action, "deny" | "reject" | "tarpit" | "silent-drop" | "auth" | "send-spoe-group") || action.starts_with("track-sc") || action.starts_with("sc-")
}

/// The redirect of `p`, if it has no TLS and sends its clients to HTTPS.
pub(super) fn to_https(p: &Proxy) -> Option<ToHttps<'_>> {
    if p.binds.is_empty() || p.binds.iter().any(|b| b.ssl) {
        return None;
    }
    let mut rules: Vec<RuleText> = p
        .http_rules
        .iter()
        .filter(|r| r.frontend)
        .filter_map(|r| match &r.action {
            HttpAction::Verbatim { response: false, text } | HttpAction::Redirect { text, .. } => Some(rule_text(text, r.line)),
            _ => None,
        })
        .collect();
    let at = rules.iter().position(|r| r.text.split_whitespace().take(3).eq(["redirect", "scheme", "https"]))?;
    let words: Vec<&str> = rules[at].text.split_whitespace().collect();
    let end = words.iter().position(|w| matches!(*w, "if" | "unless")).unwrap_or(words.len());
    // Without TLS these always hold.
    let holds = matches!(words[end..], [] | ["unless", "{", "ssl_fc", "}"] | ["if", "!{", "ssl_fc", "}"]);
    let rule = words[..end].join(" ");
    let always = at == 0 && holds && p.uses.is_empty() && super::default_target(p).is_none();
    if holds {
        rules.truncate(at);
    }
    let before = if rules.iter().any(|r| protects(&r.text)) { that_end_with_themselves(rules) } else { Vec::new() };
    Some(ToHttps { front: p, rule, always, before, limited: !holds })
}

/// The answer of a frontend that only redirects has no more of its rules here.
pub(super) fn answer_is_plain(p: &Proxy, cx: &mut Ctx<'_>) {
    if let Some(r) = p.site.after_response.iter().find(|r| !r.inherited) {
        cx.diags.warn(r.line, "http-after-response не переносится: фронтенд только перенаправляет на HTTPS, и его ответ этих заголовков не получит");
    }
}

impl ToHttps<'_> {
    /// Where the frontend is nothing but this redirect, its sites are those with TLS.
    pub(super) fn say_what_is_lost(&self, cx: &mut Ctx<'_>) {
        if self.always {
            for e in &self.front.spoe_engines {
                cx.diags.warn(e.line, format!("filter spoe {} не переносится: фронтенд только перенаправляет на HTTPS, и ответ агентов ничего не решает", e.text));
            }
            answer_is_plain(self.front, cx);
        }
    }

    /// The rules that a site with TLS gets for clients without it, with the ACLs that they name.
    fn put_before(&self, site: &mut Site, lists: &HashSet<String>, cx: &mut Ctx<'_>) {
        let rules: Vec<RuleText> = self.before.iter().map(|r| rule_text(&with_condition(&r.text, "!{ ssl_fc }", "{ ssl_fc }"), r.line)).collect();
        if rules.is_empty() {
            return;
        }
        // What the rules look at has to be there, or they would let everybody through.
        for engine in self.front.spoe_engines.iter().filter(|e| !site.spoe.iter().any(|s| s.text == e.text)) {
            cx.diags.error(engine.line, format!("filter spoe {}: он есть у фронтенда без TLS, а у сайта {} нет, и правила этого фронтенда не с чем перенести: добавьте его фронтенду с TLS", engine.text, site.host));
        }
        if let Some(r) = rules.iter().find(|r| r.text.contains("capture.req.") && !self.front.site.captures.is_empty()) {
            cx.diags.error(r.line, format!("правило читает capture.req фронтенда без TLS, а у сайта {} захваты другие: прочтите заголовок прямо (req.hdr)", site.host));
        }
        add_acls(&mut site.acls, &rules.iter().map(|r| r.text.as_str()).collect::<Vec<_>>(), &self.front.acls, cx);
        validate_more(site, &rules, lists, cx);
        site.http_request.splice(0..0, rules);
    }
}

/// Sites that were behind one of the two listeners only do not answer behind the other: a client without
/// TLS does not get at a site that is for HTTPS, nor past the rules of its frontend. `transport`: for each
/// site whether a frontend without TLS has it, whether one with TLS has, and its line.
pub(super) fn keep_apart(sites: &mut [Site], transport: &[(bool, bool, usize)], to_https: Option<&ToHttps<'_>>, lists: &HashSet<String>, cx: &mut Ctx<'_>) {
    for (site, &(plain, tls, line)) in sites.iter_mut().zip(transport) {
        let host = &site.host;
        let (rule, note) = match (plain, tls, to_https) {
            (false, true, Some(redirect)) => {
                let but = match (redirect.limited, redirect.before.is_empty()) {
                    (true, true) => ", но без условия этого redirect и без остальных его правил",
                    (true, false) => ": его правила перенесены, а запросы вне условия этого redirect перенаправляются тоже",
                    (false, true) => ", но без остальных его условий и правил",
                    (false, false) => ": его правила перенесены",
                };
                let note = format!("сайт {host} описан только на HTTPS-фронтенде: запросы по HTTP перенаправляются на HTTPS, как на фронтенде без TLS{but}");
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
        if let (false, true, Some(redirect)) = (plain, tls, to_https) {
            redirect.put_before(site, lists, cx);
        }
    }
}
