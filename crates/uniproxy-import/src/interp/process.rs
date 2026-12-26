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
    /// `mworker-max-reloads`: run.mworker_max_reloads.
    pub max_reloads: Option<(u32, usize)>,
    /// `chroot DIR`: run.chroot.
    pub chroot: Option<(String, usize)>,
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
        "mworker-max-reloads" => {
            if let Some(n) = one_number(cx, line, kw, args) {
                match u32::try_from(n) {
                    Ok(n) => p.max_reloads = Some((n, line)),
                    Err(_) => cx.diags.error(line, "mworker-max-reloads: число слишком большое"),
                }
            }
        }
        "chroot" => chroot(p, args, line, cx),
        "noreuseport" => cx.diags.warn(
            line,
            "noreuseport не переносится: каждый поток принимает со своего сокета SO_REUSEPORT, и ядро распределяет соединения сам",
        ),
        _ => return false,
    }
    true
}

/// `chroot DIR` is `run.chroot`. `chroot /` is no jail at all. With `auto` HAProxy makes a directory of its
/// own, and does not start without a jail: UniProxy has none to pick, so it has to be named.
/// `opportunistic` asks for a jail if there can be one.
fn chroot(p: &mut Process, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    match args {
        [dir] if dir.is("auto") => cx.diags.error(
            line,
            "chroot auto: UniProxy не создаёт каталог сам, процесс остался бы незапертым; назовите пустой каталог (chroot /var/empty) или откажитесь явно (chroot /)",
        ),
        [dir] if dir.is("opportunistic") => cx.diags.warn(
            line,
            "chroot opportunistic: UniProxy не выбирает каталог сам, процесс не запирается; задайте run.chroot",
        ),
        [dir] if dir.text == "/" => {}
        [dir] if dir.text.starts_with('/') => p.chroot = Some((dir.text.clone(), line)),
        [_] => cx.diags.error(line, "chroot: нужен абсолютный путь каталога"),
        _ => cx.diags.error(line, "chroot: нужен один каталог"),
    }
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
