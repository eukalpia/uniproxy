//! `log` of a site.

use uniproxy_import_base::text::quote;

use crate::flow::Cx;
use crate::tree::Stmt;

/// Where the lines go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// `stdout`, `stderr` or a file: a value of `log.access`.
    Access(String),
    /// A target of syslog.
    Target(String),
    Nowhere,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Log {
    pub output: Output,
    /// A value of `log.format`.
    pub format: String,
    /// Only what has gone wrong.
    pub errors_alone: bool,
}

/// What is told of a client, and of what it has asked for.
#[derive(Debug, Default)]
struct Hidden {
    /// `None`: the address as it is. Else the sample for it, empty for none.
    client: Option<String>,
    query: bool,
    path: bool,
}

pub fn read(cx: &mut Cx<'_>, stmt: &Stmt) -> Log {
    let mut log = Log { output: Output::Access("stderr".into()), format: "json".into(), errors_alone: false };
    if !stmt.args().is_empty() {
        stmt.spot.warn(cx.diags, "log: имя журнала не переносится, у сайта он один");
    }
    let mut hidden = Hidden::default();
    for sub in stmt.body() {
        let (args, spot) = (sub.args(), &sub.spot);
        match (sub.name(), args.as_slice()) {
            ("output", [place @ ("stdout" | "stderr")]) => log.output = Output::Access((*place).to_owned()),
            ("output", ["discard"]) => log.output = Output::Nowhere,
            ("output", ["file", file]) => {
                log.output = Output::Access(quote(file));
                if sub.body().iter().any(|s| s.name().starts_with("roll") && s.name() != "roll_disabled") || sub.block.is_none() {
                    cx.once(spot, "log: файлы журнала UniProxy сам не делит и не удаляет (Caddy делит по 100 МБ и хранит 10): нужен logrotate, новый файл UniProxy откроет сам");
                }
            }
            ("output", ["net", addr]) => {
                let (kind, rest) = addr.split_once('/').unwrap_or(("tcp", addr));
                if !matches!(kind, "tcp" | "udp") {
                    spot.error(cx.diags, format!("output net {addr}: переносятся tcp и udp"));
                    continue;
                }
                spot.warn(cx.diags, "output net: UniProxy шлёт строки как syslog (RFC 3164, по TCP — с длиной впереди), а не просто строками JSON");
                log.output = Output::Target(format!("{kind}@{rest} local0 info"));
            }
            ("output", _) => spot.error(cx.diags, format!("output {} не переносится: stdout, stderr, discard, file и net", args.join(" "))),
            ("format", _) => format(cx, sub, &mut log, &mut hidden),
            ("level", [level]) => log.errors_alone = level.eq_ignore_ascii_case("error"),
            ("hostnames" | "no_hostname" | "sampling", _) => spot.warn(cx.diags, format!("log: {} не переносится", sub.name())),
            ("core" | "include" | "exclude", _) => spot.warn(cx.diags, format!("log: {} не переносится", sub.name())),
            (name, _) => spot.error(cx.diags, format!("log: \"{name}\" не переносится")),
        }
    }
    if hidden.client.is_some() || hidden.query || hidden.path {
        let mut parts = vec!["%{+json}o %(ts)Ts".to_owned()];
        match hidden.client.as_deref() {
            None => parts.push("%(client)ci".into()),
            Some("") => {}
            Some(sample) => parts.push(format!("%(client)[{sample}]")),
        }
        parts.push("%(frontend)f %(backend)b %(server)s %(method)HM".into());
        if !hidden.path {
            parts.push(if hidden.query { "%(path)HPO".into() } else { "%(path)HU".into() });
        }
        parts.push("%(status:sint)ST %(bytes_out:sint)B %(duration_ms:sint)Ta %(termination)tsc".into());
        log.format = quote(&parts.join(" "));
    }
    cx.once(&stmt.spot, "журнал: поля строк — UniProxy (client, method, path, status, duration_us…), а не Caddy. Разбор журнала надо поправить, или задать свой вид в log.format");
    log
}

fn format(cx: &mut Cx<'_>, stmt: &Stmt, log: &mut Log, hidden: &mut Hidden) {
    let spot = &stmt.spot;
    match stmt.args().as_slice() {
        ["json"] => log.format = "json".into(),
        ["console"] => log.format = "default".into(),
        ["filter"] => {
            for sub in stmt.body() {
                match sub.name() {
                    "wrap" | "format" => {
                        if sub.args().first() == Some(&"console") {
                            log.format = "default".into();
                        }
                    }
                    "fields" => sub.body().iter().for_each(|field| filter(cx, field, hidden)),
                    _ => filter(cx, sub, hidden),
                }
            }
            return;
        }
        ["append"] => {
            spot.warn(cx.diags, "log format append не переносится: свои поля задаёт log.fields");
            return;
        }
        other => {
            spot.error(cx.diags, format!("log format {} не переносится", other.join(" ")));
            return;
        }
    }
    if stmt.block.is_some() {
        spot.warn(cx.diags, "log format: имена и вид полей не переносятся");
    }
}

/// A filter hides something from the log: what UniProxy writes as well has to stay hidden.
fn filter(cx: &mut Cx<'_>, field: &Stmt, hidden: &mut Hidden) {
    let (args, spot) = (field.args(), &field.spot);
    let path = field.name().replace("request>", "");
    match path.as_str() {
        "remote_ip" | "client_ip" => match args.as_slice() {
            ["delete"] | ["replace", _] => hidden.client = Some(String::new()),
            ["ip_mask", masks @ ..] => {
                let of = |name: &str, at: usize, most: u8| {
                    let below = field.body().iter().find(|s| s.name() == name).and_then(|s| s.words.get(1)).map(|w| w.text.as_str());
                    let text = below.or(masks.get(at).copied()).unwrap_or(if most == 32 { "32" } else { "128" });
                    text.trim_start_matches('/').parse::<u8>().ok().filter(|n| *n <= most)
                };
                match (of("ipv4", 0, 32), of("ipv6", 1, 128)) {
                    (Some(v4), Some(v6)) => hidden.client = Some(format!("src,ipmask({v4},{v6})")),
                    _ => spot.error(cx.diags, "ip_mask: длина маски от 0 до 32 и от 0 до 128"),
                }
            }
            ["hash"] => hidden.client = Some("src,sha2(256),hex,bytes(0,8)".into()),
            _ => spot.error(cx.diags, format!("фильтр {} для адреса клиента не переносится", args.join(" "))),
        },
        "uri" => match args.first() {
            Some(&"query") => {
                spot.warn(cx.diags, "log filter uri query: в журнал пишется путь без строки запроса, а не с выбранными параметрами");
                hidden.query = true;
            }
            Some(&"delete" | &"replace" | &"hash") => hidden.path = true,
            _ => spot.error(cx.diags, format!("фильтр {} для uri не переносится", args.join(" "))),
        },
        // UniProxy writes neither headers nor the port of the client nor TLS.
        "remote_port" | "headers" | "resp_headers" | "tls" | "user_id" | "host" | "proto" | "common_log" | "bytes_read" => {}
        p if p.starts_with("headers>") || p.starts_with("resp_headers>") || p.starts_with("tls>") => {}
        "duration" | "size" | "status" | "method" => spot.warn(cx.diags, format!("log filter: поле {path} остаётся в журнале")),
        _ => spot.warn(cx.diags, format!("log filter: поля {path} в журнале UniProxy нет")),
    }
}
