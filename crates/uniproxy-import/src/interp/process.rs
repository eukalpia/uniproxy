//! Process keywords of the global section (configuration.txt 3.x): who the process runs as and
//! the limits it may take. They become the `run` block.

use super::Ctx;
use super::logging::GlobalOpts;
use crate::lexer::Word;

/// What the global section says about the process. `None`: not said.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Process {
    pub user: Option<(String, usize)>,
    pub group: Option<(String, usize)>,
    pub max_open_files: Option<(u64, usize)>,
    pub open_files_hard: Option<(u64, usize)>,
    pub strict_limits: Option<(bool, usize)>,
}

/// `user`/`uid` and `group`/`gid`, `ulimit-n`, `fd-hard-limit`, `strict-limits`. `false`: not one
/// of them.
pub fn global(g: &mut GlobalOpts, kw: &str, args: &[Word], line: usize, cx: &mut Ctx<'_>) -> bool {
    let p = &mut g.process;
    match kw {
        "user" | "uid" => {
            if let Some(name) = account(cx, line, kw, args) {
                p.user = Some((name, line));
            }
        }
        "group" | "gid" => {
            if let Some(name) = account(cx, line, kw, args) {
                p.group = Some((name, line));
            }
        }
        "ulimit-n" => {
            if let Some(n) = one_number(cx, line, kw, args) {
                p.max_open_files = Some((n, line));
            }
        }
        "fd-hard-limit" => {
            if let Some(n) = one_number(cx, line, kw, args) {
                p.open_files_hard = Some((n, line));
            }
        }
        "strict-limits" => {
            if !args.is_empty() {
                cx.diags.error(line, "strict-limits не принимает аргументов");
            } else {
                p.strict_limits = Some((true, line));
            }
        }
        "noreuseport" => cx.diags.warn(
            line,
            "noreuseport не переносится: каждый поток принимает со своего сокета SO_REUSEPORT, и ядро распределяет соединения сам",
        ),
        _ => return false,
    }
    true
}

fn one_text(cx: &mut Ctx<'_>, line: usize, kw: &str, args: &[Word]) -> Option<String> {
    match args {
        [w] => Some(w.text.clone()),
        _ => {
            cx.diags.error(line, format!("{kw} принимает одно значение"));
            None
        }
    }
}

fn one_number(cx: &mut Ctx<'_>, line: usize, kw: &str, args: &[Word]) -> Option<u64> {
    let t = one_text(cx, line, kw, args)?;
    match uniproxy_config::value::parse_count_in(&t, kw, 1, 10_000_000) {
        Ok(n) => Some(u64::from(n)),
        Err(e) => {
            cx.diags.error(line, e.message);
            None
        }
    }
}

fn account(cx: &mut Ctx<'_>, line: usize, kw: &str, args: &[Word]) -> Option<String> {
    let t = one_text(cx, line, kw, args)?;
    match uniproxy_config::value::parse_account(&t) {
        Ok(name) => Some(name),
        Err(e) => {
            cx.diags.error(line, format!("{kw}: {}", e.message));
            None
        }
    }
}
