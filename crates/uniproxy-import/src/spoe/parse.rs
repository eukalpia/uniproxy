//! Low-level parser for HAProxy SPOE configuration files (`[scope]`, `spoe-agent`,
//! `spoe-message`, `spoe-group`).

use std::time::Duration;

use uniproxy_config::model::{NamedText, RuleText, SpoeArg, SpoeEngine, SpoeEvent, SpoeLog, SpoeTimeouts};

use crate::env::Env;
use crate::interp::Ctx;
use crate::lexer;
use crate::time::parse_ms;

/// Parsed raw `spoe-agent` section before resolving `use-backend` and cross-references.
#[derive(Default)]
pub(super) struct RawAgent {
    pub name: String,
    pub line: usize,
    pub use_backend: Option<(String, usize)>,
    pub messages: Vec<(String, usize)>,
    pub groups: Vec<(String, usize)>,
    pub timeouts: SpoeTimeouts,
    pub max_frame_size: u32,
    pub max_waiting_frames: u32,
    pub pipelining: bool,
    pub continue_on_error: bool,
    pub force_set_var: bool,
    pub set_on_error: Option<String>,
    pub set_process_time: Option<String>,
    pub set_total_time: Option<String>,
    pub register_var_names: Vec<String>,
    pub var_prefix: Option<String>,
    pub log: SpoeLog,
}

impl RawAgent {
    fn new(name: String, line: usize) -> Self {
        Self {
            name,
            line,
            // Without them HAProxy waits as long as the agent likes. This is long enough for one that
            // works, and it is written down, so that it can be seen and changed.
            timeouts: SpoeTimeouts { hello: Duration::from_secs(5), processing: Duration::from_secs(5), ..SpoeTimeouts::default() },
            max_frame_size: SpoeEngine::DEFAULT_MAX_FRAME_SIZE,
            max_waiting_frames: SpoeEngine::DEFAULT_MAX_WAITING_FRAMES,
            pipelining: true,
            ..Self::default()
        }
    }
}

/// Parsed raw `spoe-message` section.
pub(super) struct RawMessage {
    pub name: String,
    pub line: usize,
    pub event: Option<SpoeEvent>,
    pub cond: Option<RuleText>,
    pub acls: Vec<NamedText>,
    pub args: Vec<SpoeArg>,
}

/// Parsed raw `spoe-group` section.
pub(super) struct RawGroup {
    pub name: String,
    pub line: usize,
    pub messages: Vec<(String, usize)>,
}

/// Output of scanning one scope inside a SPOE configuration file.
pub(super) struct ParsedScope {
    pub agent: RawAgent,
    pub messages: Vec<RawMessage>,
    pub groups: Vec<RawGroup>,
    pub ok: bool,
}

enum CurSection {
    None,
    Agent,
    Message(usize),
    Group(usize),
}

/// Parses `text` for the optional `[scope_wanted]` section, emitting diagnostics at `filter_line`.
pub(super) fn parse_scope(
    text: &str,
    config_file: &str,
    scope_wanted: Option<&str>,
    filter_line: usize,
    cx: &mut Ctx<'_>,
) -> Option<ParsedScope> {
    let mut in_scope = scope_wanted.is_none();
    let mut found_scope = scope_wanted.is_none();
    let mut saw_any_scope = false;
    let mut cur = CurSection::None;
    let mut agent: Option<RawAgent> = None;
    let mut messages: Vec<RawMessage> = Vec::new();
    let mut groups: Vec<RawGroup> = Vec::new();
    let env = Env::default();
    let mut ok = true;

    for (idx, raw_line) in text.lines().enumerate() {
        let lno = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // Scope header `[scope-name]`.
        if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let scope_name = inner.trim();
            saw_any_scope = true;
            cur = CurSection::None;
            in_scope = scope_wanted == Some(scope_name);
            if in_scope {
                found_scope = true;
            }
            continue;
        }
        if !in_scope {
            continue;
        }

        let split = match lexer::split(raw_line, &env) {
            Ok(s) => s,
            Err(e) => {
                cx.diags.error(filter_line, format!("{config_file}:{lno}: ошибка разбора строки: {e:?}"));
                ok = false;
                continue;
            }
        };
        if split.words.is_empty() {
            continue;
        }
        let kw = split.words[0].text.as_str();
        let args = &split.words[1..];

        match kw {
            "spoe-agent" => {
                let Some(name) = args.first().filter(|_| args.len() == 1) else {
                    cx.diags.error(filter_line, format!("{config_file}:{lno}: spoe-agent требует ровно одно имя"));
                    ok = false;
                    continue;
                };
                if agent.is_some() {
                    cx.diags.error(filter_line, format!("{config_file}:{lno}: в одной области допустим только один spoe-agent"));
                    ok = false;
                    continue;
                }
                agent = Some(RawAgent::new(name.text.clone(), lno));
                cur = CurSection::Agent;
            }
            "spoe-message" => {
                let Some(name) = args.first().filter(|_| args.len() == 1) else {
                    cx.diags.error(filter_line, format!("{config_file}:{lno}: spoe-message требует ровно одно имя"));
                    ok = false;
                    continue;
                };
                if messages.iter().any(|m| m.name == name.text) {
                    cx.diags.error(filter_line, format!("{config_file}:{lno}: spoe-message \"{}\" объявлено дважды", name.text));
                    ok = false;
                    continue;
                }
                messages.push(RawMessage {
                    name: name.text.clone(),
                    line: lno,
                    event: None,
                    cond: None,
                    acls: Vec::new(),
                    args: Vec::new(),
                });
                cur = CurSection::Message(messages.len() - 1);
            }
            "spoe-group" => {
                let Some(name) = args.first().filter(|_| args.len() == 1) else {
                    cx.diags.error(filter_line, format!("{config_file}:{lno}: spoe-group требует ровно одно имя"));
                    ok = false;
                    continue;
                };
                if groups.iter().any(|g| g.name == name.text) {
                    cx.diags.error(filter_line, format!("{config_file}:{lno}: spoe-group \"{}\" объявлена дважды", name.text));
                    ok = false;
                    continue;
                }
                groups.push(RawGroup {
                    name: name.text.clone(),
                    line: lno,
                    messages: Vec::new(),
                });
                cur = CurSection::Group(groups.len() - 1);
            }
            _ => match cur {
                CurSection::None => {
                    cx.diags.error(
                        filter_line,
                        format!("{config_file}:{lno}: директива \"{kw}\" вне секции spoe-agent/spoe-message/spoe-group"),
                    );
                    ok = false;
                }
                CurSection::Agent => {
                    if let Some(a) = agent.as_mut()
                        && !parse_agent_line(a, kw, args, raw_line, config_file, lno, filter_line, cx)
                    {
                        ok = false;
                    }
                }
                CurSection::Message(idx) => {
                    if !parse_message_line(&mut messages[idx], kw, args, &split.words, raw_line, config_file, lno, filter_line, cx) {
                        ok = false;
                    }
                }
                CurSection::Group(idx) => {
                    if kw == "messages" && !args.is_empty() {
                        for w in args {
                            groups[idx].messages.push((w.text.clone(), lno));
                        }
                    } else {
                        cx.diags.error(
                            filter_line,
                            format!("{config_file}:{lno}: неизвестная директива \"{kw}\" в spoe-group (ожидалась messages)"),
                        );
                        ok = false;
                    }
                }
            },
        }
    }

    if !found_scope {
        let name = scope_wanted.unwrap_or("");
        cx.diags.error(filter_line, format!("filter spoe: область [{name}] не найдена в \"{config_file}\""));
        return None;
    }
    let Some(agent) = agent else {
        let hint = if scope_wanted.is_none() && saw_any_scope {
            " (укажите engine <имя> для выбора области [...])"
        } else {
            ""
        };
        cx.diags.error(filter_line, format!("filter spoe: в \"{config_file}\" не найдена секция spoe-agent{hint}"));
        return None;
    };

    Some(ParsedScope { agent, messages, groups, ok })
}

#[allow(clippy::too_many_arguments)]
fn parse_agent_line(
    agent: &mut RawAgent,
    kw: &str,
    args: &[lexer::Word],
    raw_line: &str,
    file: &str,
    lno: usize,
    filter_line: usize,
    cx: &mut Ctx<'_>,
) -> bool {
    match kw {
        "use-backend" => match args {
            [name] => {
                agent.use_backend = Some((name.text.clone(), lno));
                true
            }
            _ => {
                cx.diags.error(filter_line, format!("{file}:{lno}: use-backend требует одно имя бэкенда"));
                false
            }
        },
        "messages" => {
            if args.is_empty() {
                cx.diags.error(filter_line, format!("{file}:{lno}: messages требует хотя бы одно имя"));
                return false;
            }
            for w in args {
                agent.messages.push((w.text.clone(), lno));
            }
            true
        }
        "groups" => {
            if args.is_empty() {
                cx.diags.error(filter_line, format!("{file}:{lno}: groups требует хотя бы одно имя"));
                return false;
            }
            for w in args {
                agent.groups.push((w.text.clone(), lno));
            }
            true
        }
        "timeout" => match args {
            [kind, val] => match parse_ms(&val.text) {
                Ok(ms) if ms > 0 => {
                    let dur = Duration::from_millis(ms);
                    match kind.text.as_str() {
                        "hello" => agent.timeouts.hello = dur,
                        "idle" => agent.timeouts.idle = dur,
                        "processing" => agent.timeouts.processing = dur,
                        other => {
                            cx.diags.error(filter_line, format!("{file}:{lno}: неизвестный таймаут SPOE \"{other}\""));
                            return false;
                        }
                    }
                    true
                }
                Ok(_) => {
                    cx.diags.error(filter_line, format!("{file}:{lno}: timeout {} должен быть больше 0", kind.text));
                    false
                }
                Err(why) => {
                    cx.diags.error(filter_line, format!("{file}:{lno}: timeout {}: {why}", kind.text));
                    false
                }
            },
            _ => {
                cx.diags.error(filter_line, format!("{file}:{lno}: timeout требует вид (hello|idle|processing) и время"));
                false
            }
        },
        "max-frame-size" => match args {
            [v] => match v.text.parse::<u32>() {
                Ok(n) if (SpoeEngine::MIN_FRAME_SIZE..=SpoeEngine::MAX_FRAME_SIZE).contains(&n) => {
                    agent.max_frame_size = n;
                    true
                }
                _ => {
                    cx.diags.error(
                        filter_line,
                        format!("{file}:{lno}: max-frame-size вне диапазона {}..{}", SpoeEngine::MIN_FRAME_SIZE, SpoeEngine::MAX_FRAME_SIZE),
                    );
                    false
                }
            },
            _ => {
                cx.diags.error(filter_line, format!("{file}:{lno}: max-frame-size требует одно число"));
                false
            }
        },
        "max-waiting-frames" => match args {
            [v] => match v.text.parse::<u32>() {
                Ok(n) if (1..=SpoeEngine::MAX_WAITING_FRAMES).contains(&n) => {
                    agent.max_waiting_frames = n;
                    true
                }
                _ => {
                    cx.diags.error(filter_line, format!("{file}:{lno}: max-waiting-frames вне диапазона 1..{}", SpoeEngine::MAX_WAITING_FRAMES));
                    false
                }
            },
            _ => {
                cx.diags.error(filter_line, format!("{file}:{lno}: max-waiting-frames требует одно число"));
                false
            }
        },
        "register-var-names" => {
            if args.is_empty() {
                cx.diags.error(filter_line, format!("{file}:{lno}: register-var-names требует имена переменных"));
                return false;
            }
            for w in args {
                if !is_var_part(&w.text) {
                    cx.diags.error(filter_line, format!("{file}:{lno}: недопустимое имя переменной \"{}\"", w.text));
                    return false;
                }
                if !agent.register_var_names.contains(&w.text) {
                    agent.register_var_names.push(w.text.clone());
                }
            }
            true
        }
        "option" => parse_agent_option(agent, args, false, file, lno, filter_line, cx),
        "no" => match args {
            [opt, rest @ ..] if opt.is("option") => parse_agent_option(agent, rest, true, file, lno, filter_line, cx),
            [lg] if lg.is("log") => {
                agent.log.enabled = false;
                agent.log.global = false;
                agent.log.targets.clear();
                true
            }
            _ => {
                cx.diags.warn(filter_line, format!("{file}:{lno}: директива \"no ...\" в spoe-agent не переносится"));
                true
            }
        },
        "log" => {
            agent.log.enabled = true;
            if args.len() == 1 && args[0].is("global") {
                agent.log.global = true;
            } else if !args.is_empty() {
                let tail = raw_line.trim().strip_prefix("log").unwrap_or("").trim();
                agent.log.targets.push(RuleText {
                    text: tail.to_string(),
                    file: file.to_string(),
                    line: lno,
                    col: 1,
                });
            } else {
                cx.diags.error(filter_line, format!("{file}:{lno}: log требует global или адрес syslog"));
                return false;
            }
            true
        }
        "maxconnrate" | "maxerrrate" => {
            cx.diags.warn(filter_line, format!("{file}:{lno}: устаревшая директива \"{kw}\" в spoe-agent не переносится"));
            true
        }
        other => {
            cx.diags.error(filter_line, format!("{file}:{lno}: неизвестная директива \"{other}\" в spoe-agent"));
            false
        }
    }
}

fn parse_agent_option(
    agent: &mut RawAgent,
    args: &[lexer::Word],
    negated: bool,
    file: &str,
    lno: usize,
    filter_line: usize,
    cx: &mut Ctx<'_>,
) -> bool {
    let Some(opt) = args.first() else {
        cx.diags.error(filter_line, format!("{file}:{lno}: option требует имя"));
        return false;
    };
    let rest = &args[1..];
    match opt.text.as_str() {
        "pipelining" if rest.is_empty() => {
            agent.pipelining = !negated;
            true
        }
        "continue-on-error" if rest.is_empty() => {
            agent.continue_on_error = !negated;
            true
        }
        "force-set-var" if rest.is_empty() => {
            agent.force_set_var = !negated;
            true
        }
        "dontlog-normal" if rest.is_empty() => {
            agent.log.dontlog_normal = !negated;
            true
        }
        "set-on-error" | "set-process-time" | "set-total-time" | "var-prefix" if !negated => {
            let [val] = rest else {
                cx.diags.error(filter_line, format!("{file}:{lno}: option {} требует одно имя", opt.text));
                return false;
            };
            if !is_var_part(&val.text) {
                cx.diags.error(filter_line, format!("{file}:{lno}: option {}: недопустимое имя \"{}\"", opt.text, val.text));
                return false;
            }
            match opt.text.as_str() {
                "set-on-error" => agent.set_on_error = Some(val.text.clone()),
                "set-process-time" => agent.set_process_time = Some(val.text.clone()),
                "set-total-time" => agent.set_total_time = Some(val.text.clone()),
                "var-prefix" => agent.var_prefix = Some(val.text.clone()),
                _ => {}
            }
            true
        }
        "async" | "send-frag-payload" => {
            cx.diags.warn(
                filter_line,
                format!("{file}:{lno}: устаревшая опция \"{}\" в spoe-agent не переносится", opt.text),
            );
            true
        }
        other => {
            cx.diags.error(filter_line, format!("{file}:{lno}: неизвестная опция spoe-agent \"{other}\""));
            false
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_message_line(
    msg: &mut RawMessage,
    kw: &str,
    args: &[lexer::Word],
    all_words: &[lexer::Word],
    raw_line: &str,
    file: &str,
    lno: usize,
    filter_line: usize,
    cx: &mut Ctx<'_>,
) -> bool {
    match kw {
        "args" => {
            if args.is_empty() {
                cx.diags.error(filter_line, format!("{file}:{lno}: args требует хотя бы один аргумент"));
                return false;
            }
            for w in args {
                let (name, expr) = split_spoe_arg(&w.text);
                if expr.is_empty() {
                    cx.diags.error(filter_line, format!("{file}:{lno}: пустое выражение аргумента \"{}\"", w.text));
                    return false;
                }
                msg.args.push(SpoeArg {
                    name: name.to_string(),
                    expr: RuleText {
                        text: expr.to_string(),
                        file: file.to_string(),
                        line: lno,
                        col: 1,
                    },
                });
            }
            true
        }
        "event" => {
            let Some(ev_w) = args.first() else {
                cx.diags.error(filter_line, format!("{file}:{lno}: event требует имя события"));
                return false;
            };
            let Some(ev) = SpoeEvent::parse(&ev_w.text) else {
                cx.diags.error(filter_line, format!("{file}:{lno}: неизвестное событие SPOE \"{}\"", ev_w.text));
                return false;
            };
            if msg.event.replace(ev).is_some() {
                cx.diags.error(filter_line, format!("{file}:{lno}: event указан дважды в spoe-message \"{}\"", msg.name));
                return false;
            }
            if args.len() > 1 {
                let cond_kw = args[1].text.as_str();
                if !matches!(cond_kw, "if" | "unless") || args.len() < 3 {
                    cx.diags.error(filter_line, format!("{file}:{lno}: после имени события ожидалось if/unless <условие>"));
                    return false;
                }
                let cond_start = all_words[2].start;
                let cond_text = strip_comment(&raw_line[cond_start..]).trim().to_string();
                msg.cond = Some(RuleText {
                    text: cond_text,
                    file: file.to_string(),
                    line: lno,
                    col: 1,
                });
            }
            true
        }
        "acl" => {
            if args.len() < 2 {
                cx.diags.error(filter_line, format!("{file}:{lno}: acl требует имя и критерий"));
                return false;
            }
            let body_start = all_words[2].start;
            let body = strip_comment(&raw_line[body_start..]).trim().to_string();
            msg.acls.push(NamedText {
                name: args[0].text.clone(),
                body: RuleText {
                    text: body,
                    file: file.to_string(),
                    line: lno,
                    col: 1,
                },
            });
            true
        }
        other => {
            cx.diags.error(filter_line, format!("{file}:{lno}: неизвестная директива \"{other}\" в spoe-message"));
            false
        }
    }
}

/// Splits `[name=]expr`: `=` splits only when it precedes any `(` (matching HAProxy `flt_spoe.c`).
fn split_spoe_arg(s: &str) -> (&str, &str) {
    let paren = s.find('(').unwrap_or(s.len());
    match s[..paren].find('=') {
        Some(eq) => (&s[..eq], &s[eq + 1..]),
        None => ("", s),
    }
}

fn is_var_part(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
}

/// Strips an unquoted `#` trailing comment from a HAProxy directive tail.
fn strip_comment(s: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escape = false;
    for (i, ch) in s.char_indices() {
        if escape {
            escape = false;
            continue;
        }
        match ch {
            '\\' if !in_single => escape = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return &s[..i],
            _ => {}
        }
    }
    s
}
