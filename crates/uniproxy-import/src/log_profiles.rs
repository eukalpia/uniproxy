//! Секции `log-profile NAME` и `log ... profile NAME`. UniProxy пишет одну строку журнала на
//! запрос, когда он завершён (шаг `close`), и строку об ошибке (шаг `error`). Профиль переносится
//! как настройки секции, к которой подключён: его `format` и `sd` заменяют формат строк секции.
//! Шаги `accept`, `request`, `connect`, `response` и `drop` не переносятся.

use std::collections::HashMap;

use crate::diag::Diags;
use crate::interp::logging::LogOpts;
use crate::lexer::Word;
use crate::sections::{Directive, Kind, Section};

/// A profile, with what each step overrides. `any` is the fallback of both steps.
#[derive(Debug, Clone, Default)]
pub struct Profile {
    pub line: usize,
    pub tag: Option<String>,
    pub close_format: Option<(String, usize)>,
    pub error_format: Option<(String, usize)>,
    pub any_format: Option<(String, usize)>,
    pub sd: Option<(String, usize)>,
}

pub fn build(sections: &[Section], diags: &mut Diags) -> HashMap<String, Profile> {
    let mut out = HashMap::new();
    for s in sections.iter().filter(|s| s.kind == Kind::LogProfile) {
        let Some(name) = s.name.clone() else {
            diags.error(s.line, "секция log-profile без имени");
            continue;
        };
        let mut p = Profile { line: s.line, ..Profile::default() };
        for d in &s.body {
            directive(&mut p, d, diags);
        }
        out.insert(name, p);
    }
    out
}

fn directive(p: &mut Profile, d: &Directive, diags: &mut Diags) {
    let kw = d.words[0].text.as_str();
    match kw {
        "log-tag" => match &d.words[1..] {
            [t] => p.tag = Some(t.text.clone()),
            _ => diags.error(d.line, "log-tag: нужен один тег"),
        },
        "on" => on(p, d, diags),
        other => diags.error(d.line, format!("директива \"{other}\" не допускается в секции log-profile")),
    }
}

/// `on <step> [drop] [format <fmt>] [sd <sd_fmt>]`.
fn on(p: &mut Profile, d: &Directive, diags: &mut Diags) {
    let words: &[Word] = &d.words[1..];
    let Some(step) = words.first().map(|w| w.text.as_str()) else {
        diags.error(d.line, "on: нужен шаг (close, error или any)");
        return;
    };
    match step {
        "close" | "error" | "any" => {}
        "accept" | "request" | "connect" | "response" => {
            diags.error(d.line, format!("шаг журнала \"{step}\" не переносится: UniProxy пишет строку при завершении запроса (close) и при ошибке (error)"));
            return;
        }
        other => {
            diags.error(d.line, format!("неизвестный шаг журнала \"{other}\", допустимы close, error, any"));
            return;
        }
    }
    let mut i = 1;
    let mut format = None;
    let mut sd = None;
    while i < words.len() {
        match words[i].text.as_str() {
            "drop" => {
                diags.error(d.line, "on ... drop не переносится: UniProxy не может пропустить строку одного шага и оставить другие");
                return;
            }
            key @ ("format" | "sd") => match words.get(i + 1) {
                Some(v) => {
                    let value = (v.text.clone(), d.line);
                    if key == "format" {
                        format = Some(value);
                    } else {
                        sd = Some(value);
                    }
                    i += 2;
                }
                None => {
                    diags.error(d.line, format!("on: {key} нужен аргумент"));
                    return;
                }
            },
            other => {
                diags.error(d.line, format!("on: неизвестное слово \"{other}\""));
                return;
            }
        }
    }
    if format.is_none() && sd.is_none() {
        diags.error(d.line, "on: нужен format или sd (drop не переносится)");
        return;
    }
    match step {
        "close" => p.close_format = format.or(p.close_format.take()),
        "error" => p.error_format = format.or(p.error_format.take()),
        _ => p.any_format = format.or(p.any_format.take()),
    }
    if let Some(sd) = sd {
        p.sd = Some(sd);
    }
}

/// The `profile NAME` at the end of a `log` line: the name and the line's words without it.
pub fn split_profile(args: &[Word]) -> Option<(&str, &[Word])> {
    let [rest @ .., kw, name] = args else { return None };
    (kw.is("profile") && !rest.is_empty()).then_some((name.text.as_str(), rest))
}

/// Puts the profile on the settings of a section. A section has one profile: a second, other
/// name is an error where it is written.
pub fn attach(opts: &mut LogOpts, name: &str, line: usize, diags: &mut Diags) {
    match &opts.profile {
        Some((old, _)) if old != name => diags.error(line, format!("у секции один log-profile: уже подключён \"{old}\"")),
        _ => opts.profile = Some((name.to_string(), line)),
    }
}

/// Applies the profile named by `opts` to the settings of its section.
pub fn apply(opts: &mut LogOpts, profiles: &HashMap<String, Profile>, diags: &mut Diags) {
    let Some((name, line)) = opts.profile.clone() else { return };
    let Some(p) = profiles.get(&name) else {
        diags.error(line, format!("log-profile \"{name}\" не объявлен"));
        return;
    };
    if let Some(tag) = &p.tag {
        opts.tag = Some((tag.clone(), p.line));
    }
    let any = p.any_format.clone();
    if let Some(f) = p.close_format.clone().or(any.clone()) {
        opts.format = Some(f);
    }
    if let Some(f) = p.error_format.clone().or(any) {
        opts.error_format = Some(f);
    }
    if let Some(sd) = &p.sd {
        // Structured data is written only into rfc5424 lines, so a section without one is an error.
        let rfc5424 = opts.targets.iter().any(|(t, _)| t.split_whitespace().any(|w| w == "rfc5424"));
        if !opts.global && !opts.targets.is_empty() && !rfc5424 {
            diags.error(p.line, "sd в log-profile не действует: ни одна цель журнала секции не пишет в формате rfc5424");
        }
        opts.format_sd = Some(sd.clone());
    }
}
