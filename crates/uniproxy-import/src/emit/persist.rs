//! Route keys for persistence, retries, use_server and the pool. Only non-default values.
use super::quote;
use crate::time::format_ms;
use std::fmt::Write;
use uniproxy_config::model::{CookieMode, CookiePersist, Proxy, RetryOn};

/// `redispatch` and `persist`, as a route and as a TCP listener have them.
pub(super) fn redispatch_and_persist(out: &mut String, indent: &str, redispatch: Option<i32>, persist: bool) {
    if let Some(n) = redispatch {
        let _ = writeln!(out, "{indent}redispatch: {n}");
    }
    if persist {
        let _ = writeln!(out, "{indent}persist: true");
    }
}

/// `use_server`, as a route and as a TCP listener have it.
pub(super) fn use_server(out: &mut String, indent: &str, servers: &[uniproxy_config::model::UseServer]) {
    if !servers.is_empty() {
        let items: Vec<String> = servers
            .iter()
            .map(|u| match &u.cond {
                Some(c) => quote(&format!("{} {c}", u.server)),
                None => quote(&u.server),
            })
            .collect();
        let _ = writeln!(out, "{indent}use_server: [{}]", items.join(", "));
    }
}

pub(super) fn route_lines(out: &mut String, indent: &str, p: &Proxy) {
    if let Some(c) = &p.cookie {
        let _ = writeln!(out, "{indent}cookie: {}", cookie(c));
    }
    if p.retries != 3 {
        let _ = writeln!(out, "{indent}retries: {}", p.retries);
    }
    if p.retry_on != RetryOn::default() {
        let _ = writeln!(out, "{indent}retry_on: [{}]", retry_words(&p.retry_on).join(", "));
    }
    redispatch_and_persist(out, indent, p.redispatch, p.persist);
    use_server(out, indent, &p.use_server);
    if p.be_unpublished {
        let _ = writeln!(out, "{indent}be_unpublished: true");
    }
    list(out, indent, "force_be_switch", &p.force_be_switch);
    list(out, indent, "force_persist", &p.force_persist);
    list(out, indent, "ignore_persist", &p.ignore_persist);
    let stick: Vec<String> = p.stick.iter().map(|r| r.text.clone()).collect();
    list(out, indent, "stick", &stick);
    if p.allbackups {
        let _ = writeln!(out, "{indent}allbackups: true");
    }
    if !p.abort_on_close {
        let _ = writeln!(out, "{indent}abort_on_close: false");
    }
    if p.prefer_last_server {
        let _ = writeln!(out, "{indent}prefer_last_server: true");
    }
    if let Some(n) = p.fullconn {
        let _ = writeln!(out, "{indent}fullconn: {n}");
    }
    if let Some(n) = p.pool_max_conn {
        let _ = writeln!(out, "{indent}pool_max_conn: {n}");
    }
    if let Some(d) = p.pool_purge_delay {
        let _ = writeln!(out, "{indent}pool_purge_delay: {}", quote(&format_ms(d.as_millis() as u64)));
    }
    if let Some(n) = p.max_keep_alive_queue {
        let _ = writeln!(out, "{indent}max_keep_alive_queue: {n}");
    }
    if let Some(s) = state_value(&p.server_state) {
        let _ = writeln!(out, "{indent}server_state: {s}");
    }
    if p.checkcache {
        let _ = writeln!(out, "{indent}checkcache: true");
    }
}

pub(super) fn list(out: &mut String, indent: &str, key: &str, items: &[String]) {
    if items.is_empty() {
        return;
    }
    let quoted: Vec<String> = items.iter().map(|s| quote(s)).collect();
    let _ = writeln!(out, "{indent}{key}: [{}]", quoted.join(", "));
}

fn cookie(c: &CookiePersist) -> String {
    let mut parts = vec![format!("name: {}", quote(&c.name))];
    match c.mode {
        CookieMode::Insert => {}
        CookieMode::Rewrite => parts.push("mode: rewrite".into()),
        CookieMode::Prefix => parts.push("mode: prefix".into()),
    }
    let flags = [
        (c.preserve, "preserve"),
        (c.indirect, "indirect"),
        (c.nocache, "nocache"),
        (c.httponly, "httponly"),
        (c.secure, "secure"),
        (c.postonly, "postonly"),
    ];
    for (on, key) in flags {
        if on {
            parts.push(format!("{key}: true"));
        }
    }
    match c.domains.as_slice() {
        [] => {}
        [one] => parts.push(format!("domain: {}", quote(one))),
        many => parts.push(format!("domain: [{}]", many.iter().map(|d| quote(d)).collect::<Vec<_>>().join(", "))),
    }
    if !c.attrs.is_empty() {
        parts.push(format!("attrs: [{}]", c.attrs.iter().map(|a| quote(a)).collect::<Vec<_>>().join(", ")));
    }
    if let Some(d) = c.maxidle {
        parts.push(format!("maxidle: {}", quote(&format_ms(d.as_millis() as u64))));
    }
    if let Some(d) = c.maxlife {
        parts.push(format!("maxlife: {}", quote(&format_ms(d.as_millis() as u64))));
    }
    if let Some(key) = &c.dynamic_cookie_key {
        parts.push("dynamic: true".into());
        parts.push(format!("dynamic_cookie_key: {}", quote(key)));
    }
    format!("{{{}}}", parts.join(", "))
}

fn retry_words(r: &RetryOn) -> Vec<String> {
    let mut w: Vec<String> = Vec::new();
    let flags = [
        (r.conn_failure, "conn-failure"),
        (r.empty_response, "empty-response"),
        (r.safe_empty_response, "safe-empty-response"),
        (r.junk_response, "junk-response"),
        (r.response_timeout, "response-timeout"),
        (r.zero_rtt_rejected, "0rtt-rejected"),
    ];
    for (on, word) in flags {
        if on {
            w.push(quote(word));
        }
    }
    for code in &r.statuses {
        w.push(quote(&code.to_string()));
    }
    if w.is_empty() {
        w.push(quote("none"));
    }
    w
}

/// `server_state` as the configuration writes it: `off`, or the file. Global is the default and is
/// not written.
pub(super) fn state_value(state: &uniproxy_config::model::PoolState) -> Option<String> {
    use uniproxy_config::model::PoolState;
    match state {
        PoolState::Global => None,
        PoolState::Off => Some(super::quote("off")),
        PoolState::File(file) => Some(super::quote(&file.display().to_string())),
    }
}
