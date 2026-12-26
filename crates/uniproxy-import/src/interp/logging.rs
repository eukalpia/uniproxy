//! Logging: log-format, log-tag, option httplog, httpslog and tcplog, and the global log, log-tag and maxconn.
//! The access log format and tag are one value per process, so sections are merged in routes.
use crate::log_profiles;
use super::{Ctx, Proxy};
use crate::lexer::Word;
use crate::sections::Directive;

#[derive(Debug, Clone, Default)]
pub struct LogOpts {
    /// There is a `log` line: without one a section writes no log.
    pub on: bool,
    pub separate_errors: bool,
    pub format: Option<(String, usize)>,
    /// `log-format-sd` and its line.
    pub format_sd: Option<(String, usize)>,
    /// `error-log-format` and its line.
    pub error_format: Option<(String, usize)>,
    /// `log global` among the log lines of the section.
    pub global: bool,
    /// `log <target>` lines of the section, with their lines.
    pub targets: Vec<(String, usize)>,
    pub tag: Option<(String, usize)>,
    /// `profile NAME` of the `log` lines: the profile the section's lines are written with.
    pub profile: Option<(String, usize)>,
    /// `log to NAME[,NAME]`: the `loggers` groups the lines go to, with their lines.
    pub to: Vec<(String, usize)>,
}

#[derive(Debug, Clone, Default)]
pub struct GlobalOpts {
    pub targets: Vec<(String, usize)>,
    /// `log to NAME`: the global `loggers` groups.
    pub to: Vec<(String, usize)>,
    pub tag: Option<(String, usize)>,
    /// `profile NAME` of the global `log` lines.
    pub profile: Option<(String, usize)>,
    /// `log-send-hostname`: `None` when it is not written, `Default` without a name.
    pub send_hostname: Option<(uniproxy_config::model::SendHostname, usize)>,
    pub maxconn: Option<(u32, usize)>,
    /// `crt-base` of the global section and its line.
    pub crt_base: Option<(String, usize)>,
    /// `acme.scheduler` of the global section and its line.
    pub acme_scheduler: Option<(String, usize)>,
    /// The line of an `acme` section with `challenge-ready dns`: it asks the servers of `dns`.
    pub acme_dns_check: Option<usize>,
    /// `server-state-base` and `server-state-file` of the global section and their lines.
    pub server_state_base: Option<(String, usize)>,
    pub server_state_file: Option<(String, usize)>,
    /// `stats-file` of the global section and its line.
    pub stats_file: Option<(String, usize)>,
    /// `ssl-load-extra-del-ext`: the key of `foo.crt` is `foo.key`.
    pub key_del_ext: bool,
    /// `issuers-chain-path`
    pub issuers: Option<String>,
    /// `ca-base`, `key-base` and `default-path origin` of the global section and their lines.
    pub ca_base: Option<(String, usize)>,
    pub key_base: Option<(String, usize)>,
    pub origin: Option<(String, usize)>,
    /// `tune.h2.*` and `tune.http.maxhdr`.
    pub tune: super::tune::Tune,
    /// `set-var` and `set-var-fmt` of the global section, in order.
    pub set_vars: Vec<super::global_vars::SetVar>,
    /// The arguments of `http-err-codes` and `http-fail-codes`, in order.
    pub http_err: Vec<String>,
    pub http_fail: Vec<String>,
    /// `user`, `group`, `ulimit-n`, `fd-hard-limit`, `strict-limits`.
    pub process: super::process::Process,
    pub unix_bind: super::place::UnixBind,
    /// `node` and `description` of the global section and their lines.
    pub node: Option<(String, usize)>,
    pub description: Option<(String, usize)>,
    /// `worker-id` of the global section.
    pub worker_id: Option<(String, usize)>,
    /// `external-check`: health checks may start programs; `true`: which get the environment.
    pub external_check: Option<bool>,
    /// `insecure-setuid-wanted`
    pub setuid: bool,
    /// `anonkey`
    pub anon_key: Option<u32>,
    /// `stats socket` and `stats timeout`
    pub stats: super::command_sockets::Stats,
    /// `tune.cli.max-payload-size`
    pub max_payload: Option<u64>,
    /// `dns-accept-family`
    pub accept_family: uniproxy_config::model::AcceptFamily,
    /// Lines of `run` that say the same as a keyword (`quiet`, `tune.renice.*`): key and value.
    pub run_lines: Vec<(&'static str, String)>,
    /// `harden.reject-privileged-ports.tcp|quic`: what the line said.
    pub reject_privileged_tcp: Option<bool>,
    pub reject_privileged_quic: Option<bool>,
    pub stop: super::stop::Stop,
}

pub(super) fn option(p: &mut Proxy, name: &str, rest: &[Word], line: usize, cx: &mut Ctx<'_>, negated: bool) -> bool {
    match name {
        "httplog" => {
            if negated {
                p.logs.format = None;
                return true;
            }
            let format = match rest {
                [] => "httplog",
                [w] if w.is("clf") => "clf",
                _ => {
                    cx.diags.error(line, "option httplog: переносятся только формы без аргумента и с clf");
                    return true;
                }
            };
            set_format(p, format, line, cx);
        }
        "log-separate-errors" => p.logs.separate_errors = !negated,
        "tcplog" if rest.len() == 1 && rest[0].is("clf") && !negated => set_format(p, "clf", line, cx),
        "httpslog" | "tcplog" => {
            if !rest.is_empty() {
                cx.diags.error(line, format!("option {name}: лишние аргументы"));
            } else if negated {
                p.logs.format = None;
            } else {
                set_format(p, name, line, cx);
            }
        }
        _ => return false,
    }
    true
}

fn set_format(p: &mut Proxy, format: &str, line: usize, cx: &mut Ctx<'_>) {
    if let Some((prev, _)) = &p.logs.format
        && prev != format
    {
        cx.diags.warn(line, format!("формат журнала {format} задан вместе с {prev}: UniProxy берёт один формат на процесс"));
    }
    p.logs.format = Some((format.to_string(), line));
}

pub(super) fn log_format(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    match args {
        [f] if !f.text.is_empty() => set_format(p, &f.text, line, cx),
        _ => cx.diags.error(line, "log-format: нужна одна строка формата (в кавычках, если в ней пробелы)"),
    }
}

pub(super) fn log_tag(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    if let Some(tag) = tag_value(args, line, cx) {
        p.logs.tag = Some((tag, line));
    }
}

fn tag_value(args: &[Word], line: usize, cx: &mut Ctx<'_>) -> Option<String> {
    let [t] = args else {
        cx.diags.error(line, "log-tag: нужен один тег");
        return None;
    };
    let ok = !t.text.is_empty() && t.text.len() <= 32 && t.text.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
    if !ok {
        cx.diags.error(line, format!("log-tag \"{}\": допустимы буквы, цифры, _, . и - до 32 знаков", t.text));
        return None;
    }
    Some(t.text.clone())
}

pub(super) fn error_log_format(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    match args {
        [f] if !f.text.is_empty() => p.logs.error_format = Some((f.text.clone(), line)),
        _ => cx.diags.error(line, "error-log-format: нужна одна строка формата (в кавычках, если в ней пробелы)"),
    }
}

pub(super) fn log_format_sd(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    match args {
        [f] if f.text.starts_with('[') => p.logs.format_sd = Some((f.text.clone(), line)),
        _ => cx.diags.error(line, "log-format-sd: нужна одна строка в кавычках, начинающаяся с ["),
    }
}

/// `log global` and `log <target>` in a frontend: the lines of that frontend go to the global
/// targets, or to its own. In a backend (server state lines) the targets are not carried over.
pub(super) fn section_log(p: &mut Proxy, d: &Directive, cx: &mut Ctx<'_>) {
    p.logs.on = true;
    let mut args = &d.words[1..];
    if args.is_empty() {
        return cx.diags.error(d.line, "log: нужна цель");
    }
    if let Some((name, rest)) = log_profiles::split_profile(args) {
        log_profiles::attach(&mut p.logs, name, d.line, cx.diags);
        args = rest;
    }
    if args.first().is_some_and(|w| w.is("global")) && args.len() == 1 {
        p.logs.global = true;
        return;
    }
    if args.first().is_some_and(|w| w.is("to")) {
        if p.is_frontend() {
            push_names(&mut p.logs.to, &args[1..], d.line, cx);
        } else {
            cx.diags.warn(d.line, "журнал бэкенда не переносится: UniProxy пишет строки о серверах в общий журнал (см. global)");
        }
        return;
    }
    if p.is_frontend() {
        let text = args.iter().map(|w| w.text.as_str()).collect::<Vec<_>>().join(" ");
        p.logs.targets.push((text, d.line));
        return;
    }
    cx.diags.warn(d.line, "журнал бэкенда не переносится: UniProxy пишет строки о серверах в общий журнал (см. global)");
}

/// The names of a `log to` line: separated by commas, or by spaces.
fn push_names(out: &mut Vec<(String, usize)>, words: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let names: Vec<&str> = words.iter().flat_map(|w| w.text.split(',')).filter(|n| !n.is_empty()).collect();
    if names.is_empty() {
        cx.diags.error(line, "log to: нужно имя loggers");
        return;
    }
    for n in names {
        out.push((n.to_string(), line));
    }
}

pub fn global(g: &mut GlobalOpts, kw: &str, args: &[Word], line: usize, cx: &mut Ctx<'_>) -> bool {
    match kw {
        "log" => {
            if args.first().is_some_and(|w| w.is("to")) {
                push_names(&mut g.to, &args[1..], line, cx);
            } else if args.is_empty() {
                cx.diags.error(line, "log: нужна цель");
            } else {
                let (args, profile) = match log_profiles::split_profile(args) {
                    Some((name, rest)) => (rest, Some(name)),
                    None => (args, None),
                };
                if let Some(name) = profile {
                    match &g.profile {
                        Some((old, _)) if old != name => cx.diags.error(line, format!("у журнала один log-profile: уже подключён \"{old}\"")),
                        _ => g.profile = Some((name.to_string(), line)),
                    }
                }
                let text = args.iter().map(|w| w.text.as_str()).collect::<Vec<_>>().join(" ");
                g.targets.push((text, line));
            }
        }
        "log-tag" => {
            if let Some(t) = tag_value(args, line, cx) {
                g.tag = Some((t, line));
            }
        }
        "log-send-hostname" => {
            // Without a name HAProxy writes the name of the system, which is `default` here.
            let value = match args {
                [] => Some(uniproxy_config::model::SendHostname::Default),
                [n] if n.text.len() <= 255 && n.text.bytes().all(|b| (0x21..0x7f).contains(&b)) => {
                    Some(uniproxy_config::model::SendHostname::Name(n.text.clone()))
                }
                [_] => {
                    cx.diags.error(line, "log-send-hostname: имя из печатных ASCII-знаков без пробелов, до 255");
                    None
                }
                _ => {
                    cx.diags.error(line, "log-send-hostname принимает не больше одного имени");
                    None
                }
            };
            if let Some(v) = value {
                if g.send_hostname.is_some() {
                    cx.diags.warn(line, "log-send-hostname уже задан: берётся первое значение");
                } else {
                    g.send_hostname = Some((v, line));
                }
            }
        }
        "maxconn" => match args {
            [n] => match uniproxy_config::value::parse_max_connections(&n.text) {
                Ok(v) => g.maxconn = Some((v, line)),
                Err(e) => cx.diags.error(line, format!("maxconn: {}", e.message)),
            },
            _ => cx.diags.error(line, "maxconn принимает ровно одно число"),
        },
        _ => return false,
    }
    true
}
