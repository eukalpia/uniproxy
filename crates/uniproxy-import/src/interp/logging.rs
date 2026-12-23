//! Logging: log-format, log-tag, option httplog, httpslog and tcplog, and the global log, log-tag and maxconn.
//! The access log format and tag are one value per process, so sections are merged in routes.
use super::{Ctx, Proxy};
use crate::lexer::Word;
use crate::sections::Directive;

#[derive(Debug, Clone, Default)]
pub struct LogOpts {
    /// There is a `log` line: without one a section writes no log.
    pub on: bool,
    pub separate_errors: bool,
    pub format: Option<(String, usize)>,
    pub tag: Option<(String, usize)>,
}

#[derive(Debug, Clone, Default)]
pub struct GlobalOpts {
    pub targets: Vec<(String, usize)>,
    pub tag: Option<(String, usize)>,
    pub maxconn: Option<(u32, usize)>,
    /// `crt-base` of the global section and its line.
    pub crt_base: Option<(String, usize)>,
    /// `ca-base`, `key-base` and `default-path origin` of the global section and their lines.
    pub ca_base: Option<(String, usize)>,
    pub key_base: Option<(String, usize)>,
    pub origin: Option<(String, usize)>,
    /// `tune.h2.*` and `tune.http.maxhdr`.
    pub tune: super::tune::Tune,
    /// `user`, `group`, `ulimit-n`, `fd-hard-limit`, `strict-limits`.
    pub process: super::process::Process,
    pub unix_bind: super::place::UnixBind,
    /// `node` and `description` of the global section and their lines.
    pub node: Option<(String, usize)>,
    pub description: Option<(String, usize)>,
}

pub(super) fn option(p: &mut Proxy, name: &str, rest: &[Word], line: usize, cx: &mut Ctx<'_>, negated: bool) -> bool {
    match name {
        "httplog" => {
            if negated {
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
            } else if !negated {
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

pub(super) fn section_log(p: &mut Proxy, d: &Directive, cx: &mut Ctx<'_>) {
    p.logs.on = true;
    let args = &d.words[1..];
    if args.first().is_some_and(|w| w.is("global")) && args.len() == 1 {
        return;
    }
    cx.diags.warn(
        d.line,
        "журнал секции не переносится отдельно: UniProxy пишет все строки доступа в один журнал процесса (см. global)",
    );
}

pub fn global(g: &mut GlobalOpts, kw: &str, args: &[Word], line: usize, cx: &mut Ctx<'_>) -> bool {
    match kw {
        "log" => {
            if args.is_empty() {
                cx.diags.error(line, "log: нужна цель");
            } else if args[0].text.starts_with("ring@") {
                cx.diags.error(line, "log ring@ не переносится: кольцевой буфер UniProxy не поддерживает");
            } else {
                let text = args.iter().map(|w| w.text.as_str()).collect::<Vec<_>>().join(" ");
                g.targets.push((text, line));
            }
        }
        "log-tag" => {
            if let Some(t) = tag_value(args, line, cx) {
                g.tag = Some((t, line));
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
