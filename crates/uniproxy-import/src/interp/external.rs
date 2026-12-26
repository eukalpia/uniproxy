//! `option external-check` with `external-check command` and `external-check path`: a program that says
//! whether a server is well. The global `external-check` allows it.

use uniproxy_config::model::{CheckKind, EXTERNAL_PATH};

use super::checks::Check;
use super::logging::GlobalOpts;
use super::{Ctx, Proxy};
use crate::lexer::Word;

/// What `external-check` lines of a proxy say.
#[derive(Debug, Clone, Default)]
pub struct External {
    pub command: Option<String>,
    pub path: Option<String>,
}

/// What `option external-check` becomes, before its command is known: that may be written after it.
pub(super) fn kind() -> CheckKind {
    CheckKind::External { command: String::new(), path: String::new() }
}

pub(super) fn directive(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>, inherited: bool) {
    if !super::option::takes_checks(p, "external-check", line, cx, inherited) {
        return;
    }
    let External { command, path } = &mut p.checks.external;
    match args {
        [what, value] if what.is("command") && !value.text.is_empty() => {
            if value.text.contains('/') && !value.text.starts_with('/') {
                return cx.diags.error(line, format!("external-check command {}: нужен путь от корня или имя программы", value.text));
            }
            *command = Some(value.text.clone());
        }
        [what, value] if what.is("path") => {
            // An empty entry is the directory in which the proxy runs: nothing is looked for there.
            let dirs: Vec<&str> = value.text.split(':').filter(|dir| !dir.is_empty()).collect();
            match dirs.iter().find(|dir| !dir.starts_with('/')) {
                Some(dir) => cx.diags.error(line, format!("external-check path: {dir} — не путь от корня")),
                None if dirs.is_empty() => *path = None,
                None => *path = Some(dirs.join(":")),
            }
        }
        _ => cx.diags.error(line, "external-check: нужно command <программа> или path <каталоги>"),
    }
}

/// The lines of a proxy put together. What HAProxy refuses is refused here as well.
pub(crate) fn settle(proxies: &mut [Proxy], globals: &mut GlobalOpts, cx: &mut Ctx<'_>) {
    if let Some(keeps) = globals.external_check {
        let how = match (keeps, globals.setuid) {
            (false, false) => "true",
            (true, false) => "{preserve_env: true}",
            (false, true) => "{setuid: true}",
            (true, true) => "{preserve_env: true, setuid: true}",
        };
        globals.run_lines.push(("external_checks", how.into()));
    }
    for p in proxies.iter_mut().filter(|p| p.is_backend()) {
        let Some(Check::Wire { kind: CheckKind::External { command, path }, line }) = &mut p.check else { continue };
        if globals.external_check.is_none() {
            cx.diags.error(*line, "option external-check: в global нет external-check, без которого HAProxy не запускает программы");
        }
        match &p.checks.external.command {
            Some(program) => command.clone_from(program),
            None => cx.diags.error(*line, "option external-check: нет external-check command"),
        }
        *path = p.checks.external.path.clone().unwrap_or_else(|| EXTERNAL_PATH.into());
    }
}
