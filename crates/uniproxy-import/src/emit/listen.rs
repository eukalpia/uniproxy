//! Top-level keys: `listen` with socket options, `tls`, `limits` and `log`, and the `listen`
//! of a TCP listener.
use super::rules::{acl_block, rule_list};
use super::server_socket::{keepalive, signed_and_paced};
use super::{addr, quote};
use crate::time::format_ms;
use std::fmt::Write;
use uniproxy_config::model::{AccessLevel, AccessLog, Address, CertRef, CommandSocket, ListenOptions, LogConfig, LogFormat, MoreListen, SaveSyn, SendHostname, SeverityOutput, SiteLog, TcpTls, TlsPolicy, TlsVersion, curve_names, sigalg_names, suites_of_version};

pub(super) fn sock_fields(o: &ListenOptions) -> Vec<String> {
    let mut f = Vec::new();
    if o.names.id_at.is_some() {
        f.push(format!("id: {}", o.names.id));
    }
    if let Some(n) = &o.names.name {
        f.push(format!("name: {}", quote(n)));
    }
    if let Some(l) = &o.names.label {
        f.push(format!("label: {}", quote(l)));
    }
    if let Some(g) = &o.names.guid_prefix {
        f.push(format!("guid_prefix: {}", quote(&g.value)));
    }
    if let Some(n) = o.backlog {
        f.push(format!("backlog: {n}"));
    }
    if let Some(p) = o.proto {
        let name = match p {
            uniproxy_config::model::HttpProto::H1 => "h1",
            uniproxy_config::model::HttpProto::H2 => "h2",
        };
        f.push(format!("proto: {name}"));
    }
    if o.early_data {
        f.push("early_data: true".into());
    }
    match o.alpn.as_deref() {
        None => {}
        Some([]) => f.push("alpn: off".into()),
        Some(names) => f.push(format!("alpn: [{}]", names.join(", "))),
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
    if let Some(name) = &o.namespace {
        f.push(format!("namespace: {}", quote(name)));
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
    if let Some(from) = o.save_syn {
        f.push(format!("save_syn: {}", if from == SaveSyn::Ip { "ip" } else { "ethernet" }));
    }
    f.extend(signed_and_paced(&o.congestion_control, &o.tcp_md5));
    if let Some(d) = o.tcp_user_timeout {
        f.push(format!("tcp_user_timeout: {}", quote(&format_ms(d.as_millis() as u64))));
    }
    if let Some(k) = &o.keepalive {
        f.push(format!("keepalive: {}", keepalive(k)));
    }
    if o.nolinger {
        f.push("nolinger: true".into());
    }
    if o.socket_stats {
        f.push("socket_stats: true".into());
    }
    if o.proxy_protocol.is_on() {
        f.push("proxy_protocol: accept".into());
    }
    if let Some(n) = o.max_connections {
        f.push(format!("max_connections: {n}"));
    }
    if let Some(n) = o.max_connections_per_second {
        f.push(format!("max_connections_per_second: {n}"));
    }
    if let Some(d) = o.idle_ping {
        f.push(format!("idle_ping: {}", quote(&format_ms(d.as_millis() as u64))));
    }
    if let Some(mode) = o.mode {
        f.push(format!("mode: \"{mode:o}\""));
    }
    for (key, name) in [("user", &o.user), ("group", &o.group)] {
        if let Some(name) = name {
            f.push(format!("{key}: {}", quote(name)));
        }
    }
    f
}

fn web_value(listener: &Option<(Address, ListenOptions)>) -> String {
    let Some((first, o)) = listener else { return "off".into() };
    let fields = sock_fields(o);
    if fields.is_empty() { addresses(first, o) } else { format!("{{address: {}, {}}}", addresses(first, o), fields.join(", ")) }
}

/// The address, or the list of them.
fn addresses(first: &Address, o: &ListenOptions) -> String {
    match o.also.is_empty() {
        true => quote(&addr(first)),
        false => format!("[{}]", o.all(first).map(|a| quote(&addr(a))).collect::<Vec<_>>().join(", ")),
    }
}

/// `listen.more`.
pub(super) fn more(out: &mut String, all: &[MoreListen]) {
    if all.is_empty() {
        return;
    }
    out.push_str("  more:\n");
    for l in all {
        let _ = writeln!(out, "    {}:\n      address: {}", quote(&l.name), addresses(&l.address, &l.opts));
        if l.tls {
            out.push_str("      tls: true\n");
        }
        for field in sock_fields(&l.opts) {
            let _ = writeln!(out, "      {field}");
        }
        acl_block(out, "      ", &l.acls);
        rule_list(out, "      ", "tcp_request", &l.tcp_request);
    }
}

/// `listen.command_sockets`.
pub(super) fn command_sockets(out: &mut String, all: &[CommandSocket]) {
    if !all.is_empty() {
        out.push_str("  command_sockets:\n");
    }
    for s in all {
        let mut fields = vec![format!("address: {}", quote(&addr(&s.address)))];
        if let Some(name) = match s.level {
            AccessLevel::User => Some("user"),
            AccessLevel::Operator => None,
            AccessLevel::Admin => Some("admin"),
        } {
            fields.push(format!("level: {name}"));
        }
        if let Some(how) = match s.severity_output {
            SeverityOutput::None => None,
            SeverityOutput::Number => Some("number"),
            SeverityOutput::String => Some("string"),
        } {
            fields.push(format!("severity_output: {how}"));
        }
        if s.insecure {
            fields.push("insecure: true".into());
        }
        fields.extend(sock_fields(&s.opts));
        let _ = writeln!(out, "    - {{ {} }}", fields.join(", "));
    }
}

/// What `listen.http3` takes from the options of a listener: the network ones, which UDP has too, and early data.
fn network(o: &ListenOptions) -> ListenOptions {
    ListenOptions { early_data: o.early_data, interface: o.interface.clone(), v4v6: o.v4v6, v6only: o.v6only, transparent: o.transparent, ..ListenOptions::default() }
}

/// `listen`. `http3`: `on` when HTTP/3 listens where HTTPS does, else its address.
pub(super) fn listen(http: &Option<(Address, ListenOptions)>, https: &Option<(Address, ListenOptions)>, http3: &Option<(Address, ListenOptions)>) -> String {
    let h3 = match (http3, https) {
        (None, _) => String::new(),
        (Some((a, o)), Some((of_https, https_opts))) if a == of_https && !o.early_data && network(o) == network(&ListenOptions { early_data: false, ..https_opts.clone() }) => "  http3: on\n".to_string(),
        (Some((a, o)), _) => format!("  http3: {}\n", web_value(&Some((a.clone(), network(o))))),
    };
    format!("listen:\n  http: {}\n  https: {}\n{h3}", web_value(http), web_value(https))
}

/// A `certs` entry: a path, or `{cert: ..., key: ...}` for a certificate with its key elsewhere.
pub(super) fn cert_ref(c: &CertRef) -> String {
    match c {
        CertRef::Path(p) => quote(&p.display().to_string()),
        CertRef::Pair { cert, key } => format!("{{cert: {}, key: {}}}", quote(&cert.display().to_string()), quote(&key.display().to_string())),
    }
}

/// The keys of `policy` that differ from those of `base`.
fn policy_keys(policy: &TlsPolicy, base: &TlsPolicy) -> Vec<String> {
    let mut parts = Vec::new();
    if (policy.min_version, policy.max_version) != (base.min_version, base.max_version) {
        parts.push(format!("min_version: {}", quote(version(policy.min_version))));
        parts.push(format!("max_version: {}", quote(version(policy.max_version))));
    }
    if policy.tickets != base.tickets {
        parts.push(format!("tickets: {}", policy.tickets));
    }
    if policy.session_lifetime != base.session_lifetime {
        parts.push(format!("session_lifetime: {}", quote(&crate::time::format_ms(policy.session_lifetime.as_millis() as u64))));
    }
    if policy.session_cache != base.session_cache {
        parts.push(format!("session_cache: {}", policy.session_cache));
    }
    if policy.certificate_compression != base.certificate_compression {
        parts.push(format!("certificate_compression: {}", policy.certificate_compression));
    }
    if policy.max_record != base.max_record
        && let Some(n) = policy.max_record
    {
        parts.push(format!("max_record: {n}"));
    }
    if policy.ticket_keys != base.ticket_keys
        && let Some(path) = &policy.ticket_keys
    {
        parts.push(format!("ticket_keys: {}", quote(&path.display().to_string())));
    }
    if policy.cipher_suites != base.cipher_suites {
        parts.push(format!("cipher_suites: [{}]", quoted_list(all_if_empty(&policy.cipher_suites, all_suites))));
    }
    if policy.cipher_order != base.cipher_order {
        parts.push(format!("cipher_order: {}", policy.cipher_order.as_str()));
    }
    if policy.sigalgs != base.sigalgs {
        parts.push(format!("sigalgs: [{}]", quoted_list(all_if_empty(&policy.sigalgs, sigalg_names))));
    }
    if policy.client_sigalgs != base.client_sigalgs {
        parts.push(format!("client_sigalgs: [{}]", quoted_list(all_if_empty(&policy.client_sigalgs, sigalg_names))));
    }
    if policy.curves != base.curves {
        parts.push(format!("curves: [{}]", quoted_list(all_if_empty(&policy.curves, curve_names))));
    }
    parts
}

/// The list as it is written where it differs from that of the top-level `tls`: an empty one there
/// would mean that of the top level, not all that there is.
fn all_if_empty<T: Into<String>>(list: &[String], all: fn() -> Vec<T>) -> Vec<String> {
    if list.is_empty() { all().into_iter().map(Into::into).collect() } else { list.to_vec() }
}

fn all_suites() -> Vec<&'static str> {
    [TlsVersion::Tls13, TlsVersion::Tls12].into_iter().flat_map(suites_of_version).collect()
}

/// The ACME keys of one section. `prefix` is `acme_` inside `tls`, and empty inside `acme: {NAME: ...}`.
fn acme_pairs(acme: &crate::acme::AcmeOut, prefix: &str) -> Vec<String> {
    let key = |k: &str| format!("{prefix}{k}");
    let mut parts = Vec::new();
    if let Some(ca) = &acme.directory {
        parts.push(format!("{}: {}", key("ca"), quote(ca)));
    }
    if let Some(mail) = &acme.contact {
        parts.push(format!("{}: {}", key("email"), quote(mail)));
    }
    if let (Some(key_id), Some(mac_key)) = (&acme.eab_key_id_file, &acme.eab_mac_key_file) {
        let alg = acme.eab_mac_alg.as_deref().unwrap_or("HS256");
        parts.push(format!("{}: {{key_id_file: {}, mac_key_file: {}, mac_alg: {}}}", key("eab"), quote(key_id), quote(mac_key), quote(alg)));
    }
    if let Some(name) = &acme.profile {
        parts.push(format!("{}: {}", key("profile"), quote(name)));
    }
    if let Some(curve) = acme.key_curve {
        parts.push(format!("{}: {}", key("key_curve"), quote(curve)));
    }
    if let Some(path) = &acme.account_key {
        parts.push(format!("{}: {}", key("account_key"), quote(path)));
    }
    if acme.dns01 {
        parts.push(format!("{}: dns-01", key("challenge")));
    } else if acme.alpn01 {
        parts.push(format!("{}: tls-alpn-01", key("challenge")));
    }
    if let Some(delay) = &acme.dns_delay {
        parts.push(format!("{}: {}", key("dns_delay"), quote(delay)));
    }
    if acme.ready_cli {
        parts.push(format!("{}: true", key("dns_cli")));
    }
    if acme.ready_dns {
        parts.push(format!("{}: true", key("dns_check")));
    }
    if let Some(timeout) = &acme.dns_timeout {
        parts.push(format!("{}: {}", key("dns_timeout"), quote(timeout)));
    }
    if acme.reuse_key {
        parts.push(format!("{}: true", key("reuse_key")));
    }
    if let Some(text) = &acme.provider_name {
        parts.push(format!("{}: {}", key("provider_name"), quote(text)));
    }
    if let Some(text) = &acme.vars {
        parts.push(format!("{}: {}", key("vars"), quote(text)));
    }
    parts
}

/// The global `tls` block: what the HTTPS listener speaks, and the set of `certs`.
pub(super) fn tls(built: &crate::routes::Built) -> Option<String> {
    let (policy, sni, named, crt_store) = (&built.tls, &built.sni, &built.acme, &built.crt_store);
    let mut parts = policy_keys(policy, &TlsPolicy::default());
    parts.extend(built.ocsp.as_ref().map(|value| format!("ocsp: {value}")));
    if !built.tls_certs.is_empty() {
        let items: Vec<String> = built.tls_certs.iter().map(cert_ref).collect();
        parts.push(format!("certs: [{}]", items.join(", ")));
    }
    if !built.tls_crt_lists.is_empty() {
        let items: Vec<String> = built.tls_crt_lists.iter().map(|p| quote(&p.display().to_string())).collect();
        parts.push(format!("crt_lists: [{}]", items.join(", ")));
    }
    if let Some(entry) = &sni.default_cert {
        parts.push(format!("default_cert: {}", cert_ref(entry)));
    }
    if sni.strict {
        parts.push("strict_sni: true".to_string());
    }
    parts.extend(built.issuers.as_ref().map(|dir| format!("issuers: {}", quote(dir))));
    if built.keylog {
        parts.push("keylog: true".to_string());
    }
    if built.key_del_ext {
        parts.push("key_del_ext: true".to_string());
    }
    if crate::acme::is_in_tls(built) {
        parts.extend(acme_pairs(&named[0].out, "acme_"));
    }
    if !crt_store.is_empty() {
        let items: Vec<String> = crt_store.iter().map(crt_store_item).collect();
        parts.push(format!("crt_store: [{}]", items.join(", ")));
    }
    if !built.jwt_certs.is_empty() {
        let items: Vec<String> = built.jwt_certs.iter().map(|(name, path)| format!("{}: {}", quote(name), quote(&path.display().to_string()))).collect();
        parts.push(format!("jwt_certs: {{{}}}", items.join(", ")));
    }
    if !built.cert_options.is_empty() {
        let items: Vec<String> = built.cert_options.iter().map(cert_options_item).collect();
        parts.push(format!("cert_options: [{}]", items.join(", ")));
    }
    if let Some(value) = &built.acme_scheduler {
        parts.push(format!("acme_scheduler: {value}"));
    }
    (!parts.is_empty()).then(|| format!("tls: {{{}}}\n", parts.join(", ")))
}

/// One `tls.cert_options` entry.
fn cert_options_item(o: &uniproxy_config::model::CertOptions) -> String {
    let path = |p: &std::path::Path| quote(&p.display().to_string());
    let mut parts = vec![format!("cert: {}", path(&o.cert))];
    parts.extend(o.ocsp.as_deref().map(|p| format!("ocsp: {}", path(p))));
    parts.extend(o.issuer.as_deref().map(|p| format!("issuer: {}", path(p))));
    if o.ocsp_update {
        parts.push("ocsp_update: true".to_string());
    }
    format!("{{{}}}", parts.join(", "))
}

/// `acme: {NAME: {...}}` for the sections that are not in `tls`.
pub(super) fn acme_sections(built: &crate::routes::Built) -> Option<String> {
    if built.acme.is_empty() || crate::acme::is_in_tls(built) {
        return None;
    }
    let items: Vec<String> = built.acme.iter().map(|n| format!("{}: {{{}}}", quote(&n.name), acme_pairs(&n.out, "").join(", "))).collect();
    Some(format!("acme: {{{}}}\n", items.join(", ")))
}

/// One `tls.crt_store` entry, from a `load ... acme` line.
fn crt_store_item(e: &crate::certstore::CrtStoreOut) -> String {
    let mut parts = Vec::new();
    if let Some(alias) = &e.alias {
        parts.push(format!("alias: {}", quote(alias)));
    }
    parts.push(format!("acme: {}", quote(&e.section)));
    let domains: Vec<String> = e.domains.iter().map(|d| quote(d)).collect();
    if !domains.is_empty() {
        parts.push(format!("domains: [{}]", domains.join(", ")));
    }
    if !e.ips.is_empty() {
        parts.push(format!("ips: [{}]", e.ips.iter().map(|ip| quote(&ip.to_string())).collect::<Vec<_>>().join(", ")));
    }
    if e.generate_dummy {
        parts.push("generate_dummy: true".to_string());
        parts.push("keytype: ECDSA".to_string());
        if let Some(curve) = e.curves {
            parts.push(format!("curves: {}", quote(curve)));
        }
    }
    format!("{{{}}}", parts.join(", "))
}

pub(super) fn log(l: &LogConfig) -> Option<String> {
    let default = matches!(l.access, AccessLog::Stdout) && matches!(l.format, LogFormat::Default) && matches!(l.tcp_format, LogFormat::Default) && matches!(l.error_format, LogFormat::Default) && l.tag == "uniproxy" && l.targets.is_empty() && l.to.is_empty() && !l.separate_errors && l.send_hostname == SendHostname::Default && l.format_sd.is_none();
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
    match &l.error_format {
        LogFormat::Default => {}
        LogFormat::Json => parts.push("error_format: json".to_string()),
        LogFormat::Haproxy(f) => parts.push(format!("error_format: {}", quote(f))),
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
    if !l.to.is_empty() {
        let items: Vec<String> = l.to.iter().map(|t| quote(&t.text)).collect();
        parts.push(format!("to: [{}]", items.join(", ")));
    }
    match &l.send_hostname {
        SendHostname::Default => {}
        SendHostname::Off => parts.push("send_hostname: off".to_string()),
        SendHostname::Name(n) => parts.push(format!("send_hostname: {}", quote(n))),
    }
    if let Some(sd) = &l.format_sd {
        parts.push(format!("format_sd: {}", quote(sd)));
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

fn version(v: TlsVersion) -> &'static str {
    match v {
        TlsVersion::Tls12 => "1.2",
        TlsVersion::Tls13 => "1.3",
    }
}

fn quoted_list(items: Vec<String>) -> String {
    items.iter().map(|s| quote(s)).collect::<Vec<_>>().join(", ")
}

/// `tcp[].tls`. `top`: the policy of the top-level `tls`, which the listener has without a word.
pub(super) fn tcp_tls(t: &TcpTls, top: &TlsPolicy) -> String {
    let mut parts = Vec::new();
    let path = |p: &std::path::Path| quote(&p.display().to_string());
    if let Some(cert) = &t.cert {
        parts.push(format!("cert: {}", path(cert)));
    }
    if let Some(key) = &t.key {
        parts.push(format!("key: {}", path(key)));
    }
    if !t.certs.is_empty() {
        let certs: Vec<_> = t.certs.iter().map(cert_ref).collect();
        parts.push(format!("certs: [{}]", certs.join(", ")));
    }
    if !t.crt_lists.is_empty() {
        let lists: Vec<_> = t.crt_lists.iter().map(|p| path(p)).collect();
        parts.push(format!("crt_lists: [{}]", lists.join(", ")));
    }
    if t.strict_sni {
        parts.push("strict_sni: true".to_string());
    }
    parts.extend(policy_keys(&t.policy, top));
    if !t.alpn.is_empty() {
        let names: Vec<_> = t.alpn.iter().map(|name| quote(name)).collect();
        parts.push(format!("alpn: [{}]", names.join(", ")));
    }
    if let Some(c) = &t.client_auth {
        parts.push(format!("client_auth: {}", super::site_opts::client_auth(c)));
    }
    format!("{{{}}}", parts.join(", "))
}

/// `off`, `global`, or the block of a site's or listener's log settings, as the decoder reads it.
pub(super) fn site_log(l: &SiteLog) -> String {
    if l.off {
        return "off".to_string();
    }
    let mut parts = Vec::new();
    if l.global {
        parts.push("global: true".to_string());
    }
    if !l.targets.is_empty() {
        let items: Vec<String> = l.targets.iter().map(|t| quote(&t.text)).collect();
        parts.push(format!("targets: [{}]", items.join(", ")));
    }
    if !l.to.is_empty() {
        let items: Vec<String> = l.to.iter().map(|t| quote(&t.text)).collect();
        parts.push(format!("to: [{}]", items.join(", ")));
    }
    if let Some(t) = &l.tag {
        parts.push(format!("tag: {}", quote(t)));
    }
    match &l.format {
        Some(LogFormat::Default) => parts.push("format: default".to_string()),
        Some(LogFormat::Json) => parts.push("format: json".to_string()),
        Some(LogFormat::Haproxy(f)) => parts.push(format!("format: {}", quote(f))),
        None => {}
    }
    match &l.error_format {
        Some(LogFormat::Default) => parts.push("error_format: default".to_string()),
        Some(LogFormat::Json) => parts.push("error_format: json".to_string()),
        Some(LogFormat::Haproxy(f)) => parts.push(format!("error_format: {}", quote(f))),
        None => {}
    }
    if let Some(sd) = &l.format_sd {
        parts.push(format!("format_sd: {}", quote(sd)));
    }
    if parts.is_empty() {
        return "global".to_string();
    }
    if l.global && parts.len() == 1 {
        return "global".to_string();
    }
    format!("{{{}}}", parts.join(", "))
}
