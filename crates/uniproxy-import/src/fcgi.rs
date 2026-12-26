//! FastCGI: `fcgi-app` sections (the applications), `use-fcgi-app` in a backend, and
//! `server ... proto fcgi` (the servers that speak FastCGI).

use uniproxy_config::model::{
    Action, FastcgiApp, FastcgiAppDef, FastcgiSource, FastcgiUse, NamedText, PassHeader, RuleText, SetParam, Site,
};

use crate::diag::Diags;
use crate::interp::{Proxy, Server};
use crate::lexer::Word;
use crate::sections::{Directive, Kind, Section};

/// The `fcgi-app` sections, in order. A section without a name, or without `docroot`, is an error.
pub fn apps(sections: &[Section], diags: &mut Diags) -> Vec<FastcgiAppDef> {
    let mut out: Vec<FastcgiAppDef> = Vec::new();
    for s in sections.iter().filter(|s| s.kind == Kind::FcgiApp) {
        let Some(name) = s.name.clone() else {
            diags.error(s.line, "fcgi-app: нужно имя приложения");
            continue;
        };
        if let Some(app) = app_of(s, diags) {
            out.push(FastcgiAppDef { name, app, line: s.line, col: 1 });
        }
    }
    out
}

/// The application of one section.
fn app_of(s: &Section, diags: &mut Diags) -> Option<FastcgiApp> {
    let mut acls: Vec<NamedText> = Vec::new();
    for d in s.body.iter().filter(|d| d.words[0].text == "acl") {
        let args = &d.words[1..];
        let Some(name) = args.first() else {
            diags.error(d.line, "fcgi-app: acl без имени");
            continue;
        };
        if args.len() < 2 {
            diags.error(d.line, format!("fcgi-app: у acl \"{}\" нет условия", name.text));
            continue;
        }
        acls.push(NamedText { name: name.text.clone(), body: rule(d.tail(2), d.line) });
    }

    let mut docroot: Option<String> = None;
    let mut index: Option<String> = None;
    let mut path_info: Option<String> = None;
    let mut log_stderr = false;
    let mut pass_header: Vec<PassHeader> = Vec::new();
    let mut set_param: Vec<SetParam> = Vec::new();
    let mut keep_conn = true;
    let mut ok = true;
    for d in &s.body {
        let kw = d.words[0].text.as_str();
        let args = &d.words[1..];
        let texts: Vec<&str> = args.iter().map(|w| w.text.as_str()).collect();
        match (kw, texts.as_slice()) {
            ("acl", _) => {}
            ("docroot", [path]) => docroot = Some((*path).to_string()),
            ("index", [name]) => index = Some((*name).to_string()),
            ("path-info", [re]) => path_info = Some((*re).to_string()),
            ("log-stderr", [first, ..]) => {
                log_stderr = true;
                if *first != "global" {
                    diags.warn(d.line, "log-stderr: цель журнала не переносится: строки STDERR идут в журнал UniProxy");
                }
            }
            ("pass-header" | "set-param", [name, ..]) if !is_name(name) => {
                diags.error(d.line, format!("{kw}: имя {name:?} не переносится: нужны буквы, цифры, - и _"));
                ok = false;
            }
            ("pass-header", [name, rest @ ..]) => match condition(d, rest, diags) {
                Some(cond) => pass_header.push(PassHeader { name: (*name).to_string(), cond }),
                None => ok = false,
            },
            ("set-param", [name, value, rest @ ..]) => match condition(d, rest, diags) {
                Some(cond) => set_param.push(SetParam { name: (*name).to_string(), value: (*value).to_string(), cond }),
                None => ok = false,
            },
            ("option", ["keep-conn"]) => keep_conn = true,
            ("no", ["option", "keep-conn"]) => keep_conn = false,
            ("no", ["option", "get-values" | "mpxs-conns"]) | ("option", ["max-reqs", "1"]) => {}
            ("option", [what @ ("get-values" | "mpxs-conns")] | [what @ "max-reqs", _]) => {
                diags.warn(d.line, format!("option {what} не нужна: соединение с приложением несёт один запрос за раз, свободные соединения используются снова"));
            }
            _ => {
                diags.error(d.line, format!("директива \"{kw}\" в fcgi-app не переносится"));
                ok = false;
            }
        }
    }
    let Some(docroot) = docroot else {
        diags.error(s.line, format!("fcgi-app \"{}\": нужна директива docroot", s.name.as_deref().unwrap_or("")));
        return None;
    };
    if !ok {
        return None;
    }
    Some(FastcgiApp { docroot, index, path_info, log_stderr, pass_header, set_param, acls, keep_conn, ..FastcgiApp::default() })
}

/// A name of a header or of a parameter, as `fastcgi_apps` takes it.
fn is_name(name: &str) -> bool {
    (1..=256).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// The condition after a `pass-header` or `set-param` name: nothing, or `if ...` / `unless ...`.
fn condition(d: &Directive, rest: &[&str], diags: &mut Diags) -> Option<Option<String>> {
    // As it is written, with its quotes.
    let text = d.tail(d.words.len() - rest.len());
    match rest {
        [] => Some(None),
        ["if" | "unless", _, ..] => Some(Some(text.to_string())),
        _ => {
            diags.error(d.line, format!("ожидалось if или unless с условием, а не \"{text}\""));
            None
        }
    }
}

fn rule(text: &str, line: usize) -> RuleText {
    RuleText { text: text.to_string(), file: String::new(), line, col: 1 }
}

/// The FastCGI use of a backend, from `use-fcgi-app` and the `proto fcgi` servers.
///
/// `Some(None)`: plain HTTP. `None`: the combination is wrong, and the error is given.
pub fn use_of(back: &Proxy, servers: &[&Server], diags: &mut Diags) -> Option<Option<FastcgiUse>> {
    let fcgi_count = servers.iter().filter(|s| s.params.fcgi).count();
    let first_fcgi = servers.iter().find(|s| s.params.fcgi);
    match (&back.fcgi_app, first_fcgi) {
        (None, None) => Some(None),
        (None, Some(first)) => {
            diags.error(first.line, format!("сервер \"{}\" с proto fcgi, а в бэкенде нет use-fcgi-app", first.name));
            None
        }
        (Some((name, line)), None) => {
            diags.error(*line, format!("use-fcgi-app \"{name}\": в бэкенде нет серверов с proto fcgi"));
            None
        }
        (Some((name, line)), Some(_)) => {
            if fcgi_count != servers.len() {
                diags.error(*line, "use-fcgi-app: FastCGI и HTTP серверы в одном бэкенде не поддерживаются");
                return None;
            }
            Some(Some(FastcgiUse { source: FastcgiSource::Named(name.clone()), line: *line, col: 1 }))
        }
    }
}

/// Every `use-fcgi-app` names an `fcgi-app` section. Checked once the sites are built.
pub fn check_refs(sites: &[Site], apps: &[FastcgiAppDef], diags: &mut Diags) {
    for site in sites {
        for route in &site.routes {
            let Action::Proxy(p) = &route.action else { continue };
            let Some(FastcgiUse { source: FastcgiSource::Named(name), line, .. }) = &p.fastcgi else { continue };
            if !apps.iter().any(|a| &a.name == name) {
                diags.error(*line, format!("use-fcgi-app \"{name}\": нет секции fcgi-app с таким именем"));
            }
        }
    }
}

/// `use-fcgi-app NAME` in a backend: the name of the application.
pub fn use_fcgi_app(p: &mut Proxy, args: &[Word], line: usize, diags: &mut Diags) {
    match args {
        [name] => {
            if let Some((_, first)) = &p.fcgi_app {
                diags.error(line, format!("use-fcgi-app уже задан в строке {first}"));
                return;
            }
            p.fcgi_app = Some((name.text.clone(), line));
        }
        _ => diags.error(line, "use-fcgi-app: нужно имя приложения"),
    }
}
