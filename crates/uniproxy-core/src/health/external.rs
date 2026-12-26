//! `option external-check`: a program of the operator says whether a server is well.
//!
//! It is started directly and never through a shell, as the user of this process, and the server is well
//! if it ends with 0 before the check's `timeout`. When its time is up it is asked to end, and killed
//! with all that it has started if it does not. No more than [`Allowed::at_once`] of them run at a time in
//! the whole process, the ones that are being ended among them; the others wait, and their time begins with
//! their turn. Nothing at all is started without the word of the configuration
//! (`run.external_checks`).

use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, OnceLock};
use std::time::Duration;

use uniproxy_addr::Addr;
use uniproxy_io::program::{End, Program};
use uniproxy_rt as rt;

use super::turns::Turns;
use super::{CheckParams, Outcome};
use crate::lb::{Origin, Server};

/// What `run.external_checks` says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Allowed {
    /// The programs get the environment of this process as well.
    pub keep_env: bool,
    /// They may have more rights than this process, by the marks of their files (setuid).
    pub setuid: bool,
    pub at_once: u32,
}

static ALLOWED: OnceLock<Allowed> = OnceLock::new();

/// Lets the checks of this process start programs. Only the first call counts.
pub fn allow(how: Allowed) {
    let _ = ALLOWED.set(how);
}

#[derive(Debug, Clone)]
pub struct ExternalProbe {
    /// A path, or a name that is looked for in the directories of `path`.
    pub command: String,
    /// The `PATH` of the program.
    pub path: String,
}

/// The reason of a check that took too long, by which the statistics know it.
pub(super) const TIMED_OUT: &str = "External check timeout";
/// What HAProxy has for "there is none" among the arguments.
const NOT_USED: &str = "NOT_USED";
/// How long a program may take to end when it is asked to.
const GRACE: Duration = Duration::from_secs(1);
/// How often it is looked whether a program has ended: at first, and in the end.
const LOOKS: [Duration; 2] = [Duration::from_millis(1), Duration::from_millis(50)];
/// As the systems follow.
const MOST_LINKS: u32 = 40;
/// What this process keeps in its environment for itself.
const OURS: &str = "UNIPROXY_";

impl ExternalProbe {
    /// The program, if there is one in the directory tree `root` (that of `run.chroot`), which it is
    /// looked for in; with its path as it is from in there. An error says why it cannot run.
    pub fn find(&self, root: Option<&Path>) -> Result<PathBuf, String> {
        let seen_from_here = |path: &Path| match root {
            Some(root) => inside(root, path),
            None => path.to_path_buf(),
        };
        let place = root.map(|root| format!(" in {} (run.chroot)", root.display())).unwrap_or_default();
        let runs = |path: &Path| std::fs::metadata(seen_from_here(path)).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0);
        let found = match self.command.starts_with('/') {
            true => Some(PathBuf::from(&self.command)).filter(|p| runs(p)),
            false => self.path.split(':').filter(|dir| dir.starts_with('/')).map(|dir| Path::new(dir).join(&self.command)).find(|p| runs(p)),
        };
        let found = found.ok_or_else(|| format!("external check: there is no program {} that may be run{place}", self.command))?;
        // A script needs its interpreter as well.
        if let Some(interpreter) = interpreter_of(&seen_from_here(&found)).filter(|i| !runs(i)) {
            return Err(format!("external check: {} needs {}, which is not there{place}", found.display(), interpreter.display()));
        }
        Ok(found)
    }

    /// The arguments and the variables that HAProxy documents.
    fn told(&self, server: &Server, file: &Path) -> (Vec<OsString>, Vec<(OsString, OsString)>) {
        let apart = |addr: Option<Addr>| match addr {
            Some(Addr::Ip(a)) => (a.ip().to_string(), a.port().to_string()),
            Some(Addr::Unix(u)) => (Addr::Unix(u).to_string().trim_start_matches("unix:").to_string(), String::new()),
            None => (String::new(), String::new()),
        };
        let pool = server.pool();
        let unknown = Origin::default();
        let origin = pool.as_ref().and_then(|pool| pool.origin()).unwrap_or(&unknown);
        let (proxy, its) = (apart(origin.listener), apart(Some(server.addr())));
        let or_not_used = |text: &str| OsString::from(if text.is_empty() { NOT_USED } else { text });
        let args = [&proxy.0, &proxy.1, &its.0, &its.1].map(|text| or_not_used(text));
        let args = std::iter::once(file.as_os_str().to_os_string()).chain(args).collect();
        let [master, worker] = uniproxy_acl::fetch::process_ids();
        let proto = match (server.http2, origin.is_http) {
            (true, _) => "h2",
            (false, true) => "h1",
            (false, false) => "tcp",
        };
        let vars = [
            ("PATH", self.path.clone()),
            ("HAPROXY_MASTER_ID", master.unwrap_or_default().to_string()),
            ("HAPROXY_WORKER_ID", worker.unwrap_or_default().to_string()),
            ("HAPROXY_PROXY_NAME", origin.name.clone()),
            ("HAPROXY_PROXY_ID", origin.id.to_string()),
            ("HAPROXY_PROXY_ADDR", proxy.0),
            ("HAPROXY_PROXY_PORT", proxy.1),
            ("HAPROXY_SERVER_NAME", server.name().to_string()),
            ("HAPROXY_SERVER_ID", server.id().to_string()),
            ("HAPROXY_SERVER_ADDR", its.0),
            ("HAPROXY_SERVER_PORT", its.1),
            ("HAPROXY_SERVER_MAXCONN", server.max_connections().to_string()),
            ("HAPROXY_SERVER_CURCONN", server.active().to_string()),
            ("HAPROXY_SERVER_SSL", u8::from(server.tls.is_some()).to_string()),
            ("HAPROXY_SERVER_PROTO", proto.to_string()),
        ];
        (args, vars.map(|(name, value)| (name.into(), value.into())).into())
    }
}

/// Where `path` is for one who is not in the tree `root` yet: links are followed as from in there.
fn inside(root: &Path, path: &Path) -> PathBuf {
    let mut left: Vec<OsString> = path.components().rev().map(|c| c.as_os_str().to_os_string()).collect();
    let (mut at, mut links) = (PathBuf::new(), 0);
    while let Some(name) = left.pop() {
        match name.as_encoded_bytes() {
            b"/" => at.clear(),
            b"." => {}
            b".." => drop(at.pop()),
            _ => match std::fs::read_link(root.join(&at).join(&name)) {
                Ok(to) if links < MOST_LINKS => {
                    links += 1;
                    left.extend(to.components().rev().map(|c| c.as_os_str().to_os_string()));
                }
                _ => at.push(name),
            },
        }
    }
    root.join(at)
}

/// The program that the first line of a script names (`#!/bin/sh`).
fn interpreter_of(file: &Path) -> Option<PathBuf> {
    let mut head = Vec::new();
    std::fs::File::open(file).ok()?.take(256).read_to_end(&mut head).ok()?;
    let line = head.strip_prefix(b"#!")?.split(|b| *b == b'\n').next()?;
    let name = std::str::from_utf8(line).ok()?.split_whitespace().next()?;
    Some(PathBuf::from(name))
}

/// For the whole process.
static TURNS: LazyLock<Turns> = LazyLock::new(Turns::default);

/// Runs the program of `probe` for `server`.
pub(super) async fn run(server: &Server, p: &CheckParams, probe: &ExternalProbe) -> Result<Outcome, String> {
    let allowed = *ALLOWED.get().ok_or("External check error: run.external_checks is off")?;
    let turn = TURNS.wait(allowed.at_once).await;
    // Beside the event loop: the file may be on a slow disk.
    let probe = probe.clone();
    let (args, vars) = probe.told(server, Path::new(&probe.command));
    let start = move || {
        let started = probe.find(None).and_then(|file| begin(&file, args, vars, allowed).map_err(|e| format!("External check error: cannot start {}: {e}", file.display())));
        (started, turn)
    };
    let (started, turn) = rt::aside(start).await.ok_or("External check error: no thread to start it")?;
    let mut program = started?;
    match ends_by(&mut program, rt::now() + p.timeout).await {
        Some(End::Code(0)) => Ok(Outcome::Pass),
        Some(End::Code(code)) => Err(format!("External check error, code: {code}")),
        Some(End::Signal(signal)) => Err(format!("External check error, ended by signal {signal}")),
        None => {
            // The check is over; its place is taken until the program is really gone.
            program.ask_to_end();
            rt::spawn(async move {
                if ends_by(&mut program, rt::now() + GRACE).await.is_none() {
                    program.kill();
                    while program.ended().is_none() {
                        rt::sleep(LOOKS[1]).await;
                    }
                }
                drop(turn);
            });
            Err(TIMED_OUT.into())
        }
    }
}

fn begin(file: &Path, mut args: Vec<OsString>, vars: Vec<(OsString, OsString)>, allowed: Allowed) -> std::io::Result<Program> {
    args[0] = file.as_os_str().to_os_string();
    let kept: Vec<_> = match allowed.keep_env {
        true => std::env::vars_os().filter(|(name, _)| !name.to_string_lossy().starts_with(OURS) && vars.iter().all(|(n, _)| n != name)).collect(),
        false => Vec::new(),
    };
    let args: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
    let env: Vec<(&OsStr, &OsStr)> = kept.iter().chain(&vars).map(|(n, v)| (n.as_os_str(), v.as_os_str())).collect();
    Program::start(file, &args, &env, allowed.setuid)
}

/// How `program` ends, if it does so before `by`.
async fn ends_by(program: &mut Program, by: std::time::Instant) -> Option<End> {
    let mut nap = LOOKS[0];
    loop {
        if let Some(end) = program.ended() {
            return Some(end);
        }
        let left = by.saturating_duration_since(rt::now());
        if left.is_zero() {
            return None;
        }
        rt::sleep(nap.min(left)).await;
        nap = (nap * 2).min(LOOKS[1]);
    }
}
