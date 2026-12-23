//! Top-level keys: `listen` with socket options, `tls`, `limits` and `log`, and the `listen`
//! of a TCP listener.
use super::{addr, quote};
use crate::time::format_ms;
use std::time::Duration;
use uniproxy_config::model::{AccessLog, Address, ListenOptions, LogConfig, LogFormat, TlsVersion};
use crate::interp::ListenTls;

pub(super) fn sock_fields(o: &ListenOptions) -> Vec<String> {
    let mut f = Vec::new();
    if let Some(n) = o.backlog {
        f.push(format!("backlog: {n}"));
    }
    if o.defer_accept {
        f.push("defer_accept: true".into());
    }
    if o.tfo {
        f.push("tfo: true".into());
    }
    if let Some(n) = o.mss {
        f.push(format!("mss: {n}"));
    }
    if let Some(i) = &o.interface {
        f.push(format!("interface: {}", quote(i)));
    }
    if o.v4v6 {
        f.push("v4v6: true".into());
    }
    if o.v6only {
        f.push("v6only: true".into());
    }
    if o.transparent {
        f.push("transparent: true".into());
    }
    if let Some(d) = o.tcp_user_timeout {
        f.push(format!("tcp_user_timeout: {}", quote(&format_ms(d.as_millis() as u64))));
    }
    if o.proxy_protocol {
        f.push("proxy_protocol: accept".into());
    }
    f
}

fn web_value(a: &Option<Address>, o: &ListenOptions) -> String {
    match a {
        None => "off".into(),
        Some(a) => {
            let fields = sock_fields(o);
            if fields.is_empty() {
                quote(&addr(a))
            } else {
                format!("{{address: {}, {}}}", quote(&addr(a)), fields.join(", "))
            }
        }
    }
}

pub(super) fn listen(http: &Option<Address>, https: &Option<Address>, http_opts: &ListenOptions, https_opts: &ListenOptions) -> String {
    format!(
        "listen: {{http: {}, https: {}}}\n",
        web_value(http, http_opts),
        web_value(https, https_opts)
    )
}

/// The global `tls` block: the versions and tickets of the listener when a bind sets them, and
/// the set of `certs`.
pub(super) fn tls(listener: Option<ListenTls>, certs: &[String], acme: &crate::acme::AcmeOut) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(t) = listener {
        if t.min != TlsVersion::Tls12 || t.max != TlsVersion::Tls13 {
            let text = |v: TlsVersion| if v == TlsVersion::Tls12 { "1.2" } else { "1.3" };
            parts.push(format!("min_version: {}", quote(text(t.min))));
            parts.push(format!("max_version: {}", quote(text(t.max))));
        }
        if !t.tickets {
            parts.push("tickets: false".to_string());
        }
    }
    if !certs.is_empty() {
        let items: Vec<String> = certs.iter().map(|c| quote(c)).collect();
        parts.push(format!("certs: [{}]", items.join(", ")));
    }
    if let Some(ca) = &acme.directory {
        parts.push(format!("acme_ca: {}", quote(ca)));
    }
    if let Some(mail) = &acme.contact {
        parts.push(format!("acme_email: {}", quote(mail)));
    }
    (!parts.is_empty()).then(|| format!("tls: {{{}}}\n", parts.join(", ")))
}

pub(super) fn limits(max_connections: Option<u32>, header_timeout: Option<Duration>) -> Option<String> {
    let connections = max_connections.map(|n| format!("max_connections: {n}"));
    let timeout = header_timeout.map(|d| format!("header_timeout: {}", quote(&format_ms(d.as_millis() as u64))));
    let parts: Vec<String> = connections.into_iter().chain(timeout).collect();
    (!parts.is_empty()).then(|| format!("limits: {{{}}}\n", parts.join(", ")))
}

pub(super) fn log(l: &LogConfig) -> Option<String> {
    let default = matches!(l.access, AccessLog::Stdout) && matches!(l.format, LogFormat::Default) && matches!(l.tcp_format, LogFormat::Default) && l.tag == "uniproxy" && l.targets.is_empty() && !l.separate_errors;
    if default {
        return None;
    }
    let mut parts = Vec::new();
    if matches!(l.access, AccessLog::Off) {
        parts.push("access: off".to_string());
    }
    if let LogFormat::Haproxy(f) = &l.format {
        parts.push(format!("format: {}", quote(f)));
    }
    if let LogFormat::Haproxy(f) = &l.tcp_format
        && l.tcp_format != l.format.for_tcp()
    {
        parts.push(format!("tcp_format: {}", quote(f)));
    }
    if l.separate_errors {
        parts.push("separate_errors: true".to_string());
    }
    if l.tag != "uniproxy" {
        parts.push(format!("tag: {}", quote(&l.tag)));
    }
    if !l.targets.is_empty() {
        let items: Vec<String> = l.targets.iter().map(|t| quote(&t.text)).collect();
        parts.push(format!("targets: [{}]", items.join(", ")));
    }
    Some(format!("log: {{{}}}\n", parts.join(", ")))
}

pub(super) fn tcp_listen(a: &Address, o: &ListenOptions) -> String {
    let fields = sock_fields(o);
    if fields.is_empty() {
        quote(&addr(a))
    } else {
        format!("{{address: {}, {}}}", quote(&addr(a)), fields.join(", "))
    }
}
