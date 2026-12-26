//! The state of the servers across a reload and a restart (`server_state` in the configuration;
//! HAProxy's `server-state-file`).
//!
//! A process reads the file while it builds its services, before any check or request, and before
//! it drops its rights or enters a chroot. The file is written by the master, which does neither, and never by a worker:
//! a worker answers over its link (see `uniproxy_io::link`) with the text of its state. At a
//! reload the master asks the running worker before it starts the new one, so the new one reads
//! what the old one had; at a stop the worker answers without being asked. In between the master
//! asks every few seconds and writes what has changed, for a crash gives no time to. A worker
//! without a master (`--no-supervisor`) writes the file itself, when it stops; so with a chroot it reads it in there, too.

use std::collections::{HashMap, HashSet};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use uniproxy_admin::ServerState;
use uniproxy_admin::state_file::{self, MAX_FILE, Refused, StateFile};
use uniproxy_config::model::ServerStateFile;
use uniproxy_core::health::Checks;
use uniproxy_core::lb::{Pool, Saved};
use uniproxy_core::overview::Overview;
use uniproxy_io::link::Said;
use uniproxy_rt::note;

/// What this process writes: the file, whether it writes it, and the listeners whose servers it
/// writes. Set once, when the services are built.
static KEEP: OnceLock<Keep> = OnceLock::new();

struct Keep {
    path: PathBuf,
    save: bool,
    overviews: Vec<Overview>,
}

/// The file of the configuration: a relative path is relative to the directory of the
/// configuration.
pub(crate) fn path_of(config: &ServerStateFile, dir: Option<&Path>) -> PathBuf {
    match dir {
        Some(d) if config.file.is_relative() => d.join(&config.file),
        _ => config.file.clone(),
    }
}

/// A file, as it was read: that is done while this process has its rights still, and before the servers have the
/// addresses of their names.
pub(crate) struct Loaded {
    path: PathBuf,
    /// For the servers of this backend alone.
    only: Option<String>,
    content: Result<Option<(Vec<u8>, Duration)>, String>,
}

/// The file of the configuration.
pub(crate) fn read_own(config: &ServerStateFile, dir: Option<&Path>) -> Loaded {
    let path = path_of(config, dir);
    Loaded { content: read(&path), path, only: None }
}

/// The files of the routes and TCP pools that have one of their own (`server_state`): each is for the servers of its
/// own pool, by its statistics name. The process does not write them.
pub(crate) fn read_pools(files: Vec<(String, PathBuf)>, dir: Option<&Path>) -> Vec<Loaded> {
    let of = |(name, file): (String, PathBuf)| {
        let path = match dir {
            Some(d) if file.is_relative() => d.join(file),
            _ => file,
        };
        Loaded { content: read(&path), path, only: Some(name) }
    };
    files.into_iter().map(of).collect()
}

/// Keeps the servers of `overviews`, to answer for the file when the process stops or is replaced.
pub(crate) fn keep(config: &ServerStateFile, dir: Option<&Path>, overviews: Vec<Overview>) {
    let _ = KEEP.set(Keep { path: path_of(config, dir), save: config.save, overviews });
}

impl Loaded {
    /// Applies it to the servers of `overviews`, before any check or request. A file that is missing, broken or too big
    /// changes nothing but what the warnings say. `tasks` are the health checks of each pool: they give the thresholds.
    pub(crate) fn apply(&self, overviews: &[Overview], tasks: &[(Arc<Pool>, Checks)]) {
        let (path, only) = (&self.path, self.only.as_deref());
        match &self.content {
            Ok(None) => note!("server state: {} does not exist yet; the servers start as configured", path.display()),
            Err(e) => note!("warning: server state {}: {e}; the servers start as configured", path.display()),
            Ok(Some((bytes, age))) => match state_file::read(bytes) {
                Ok(file) => apply_file(path, &file, *age, overviews, tasks, only),
                Err(Refused::Empty) => note!("server state {}: the file is empty", path.display()),
                Err(Refused::Version) => note!("warning: server state {}: not a version 1 state file; ignored", path.display()),
                Err(Refused::TooBig) => note!("warning: server state {}: bigger than {MAX_FILE} bytes; ignored", path.display()),
            },
        }
    }
}

/// Applies the lines of `file`, written `age` ago, to the servers of the backend `only` (all when
/// `None`), and tells what did not apply.
fn apply_file(path: &Path, file: &StateFile, age: Duration, overviews: &[Overview], tasks: &[(Arc<Pool>, Checks)], only: Option<&str>) {
    if file.broken > 0 {
        note!("warning: server state {}: {} line(s) not valid, skipped", path.display(), file.broken);
    }
    let rows: HashMap<(String, String), &ServerState> = file.rows.iter().map(|r| ((r.be_name.clone(), r.srv_name.clone()), r)).collect();
    // A file of one backend alone is for the pool that has it, whatever that is called there: HAProxy writes its
    // own name of the backend, and a TCP listener is called by its address here.
    let named_there = only.filter(|only| !file.rows.iter().any(|r| r.be_name == *only)).and(file.rows.first()).map(|r| &r.be_name).filter(|one| file.rows.iter().all(|r| r.be_name == **one));
    let by_pool: HashMap<*const Pool, &Checks> = tasks.iter().map(|(pool, c)| (Arc::as_ptr(pool), c)).collect();
    let mut used = HashSet::new();
    for overview in overviews {
        for backend in overview.backends.iter().filter(|b| only.is_none_or(|n| b.name == n)) {
            let checks = by_pool.get(&Arc::as_ptr(&backend.pool)).copied();
            let servers = backend.pool.servers();
            for (i, server) in servers.iter().enumerate() {
                let key = (named_there.unwrap_or(&backend.name).clone(), server.name().to_owned());
                let Some(row) = rows.get(&key) else { continue };
                used.insert(key.clone());
                let params = checks.and_then(|c| c.of(i));
                let check = params.map(|p| (p.rise, p.fall));
                // A literal address the operator moved counts only while the configuration still
                // has the address it had when the move was saved.
                let host = server.host();
                let literal = host.parse::<std::net::SocketAddr>().is_ok();
                let mut state = saved(row);
                state.since_change = state.since_change.saturating_add(age.as_secs());
                // Without an agent nobody could take it back.
                state.agent_down = file.agent_down.contains(&key) && params.is_some_and(|p| p.agent.is_some());
                if literal && file.moved.get(&key).map(String::as_str) != Some(host) {
                    state.addr = None;
                }
                server.restore(&state, check);
            }
        }
    }
    let unknown = rows.len() - used.len();
    if unknown > 0 {
        note!("warning: server state {}: {unknown} server(s) in the file are not in the configuration; skipped", path.display());
    }
}

fn saved(row: &ServerState) -> Saved {
    Saved {
        op_state: row.srv_op_state as u8,
        admin_state: row.srv_admin_state as u8,
        uweight: row.srv_uweight as u16,
        iweight: row.srv_iweight as u16,
        since_change: row.srv_last_change_secs,
        check_status: row.srv_check_status as u8,
        check_result: row.srv_check_result as u8,
        check_health: row.srv_check_health,
        check_state: row.srv_check_state as u8,
        agent_state: row.srv_agent_state as u8,
        agent_down: false,
        addr: row.srv_addr.parse().ok(),
        port: row.srv_port,
    }
}

/// The whole file and how long ago it was written, or `None` when there is none. Opened without
/// blocking on a FIFO and checked on the open descriptor; as root no link of another user is followed.
fn read(path: &Path) -> Result<Option<(Vec<u8>, Duration)>, String> {
    let file = match uniproxy_io::file::open_regular_read(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let meta = file.metadata().map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    file.take(MAX_FILE as u64 + 1).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    let age = meta.modified().ok().and_then(|t| t.elapsed().ok()).unwrap_or_default();
    Ok(Some((bytes, age)))
}

/// The text of this process's state: what `show servers state` shows, a `# moved` line for each
/// literal address that differs from the configuration, and a `# agent-down` line for each server that
/// its agent has taken down. Empty when it keeps no file.
fn snapshot() -> Vec<u8> {
    let Some(keep) = KEEP.get().filter(|k| k.save) else { return Vec::new() };
    let mut text = uniproxy_admin::server_state_text(&keep.overviews);
    for overview in &keep.overviews {
        for backend in &overview.backends {
            for server in backend.pool.servers().iter() {
                if server.agent_says_down() {
                    text.push_str(&format!("{}{} {}\n", uniproxy_admin::state_file::AGENT_DOWN, backend.name, server.name()));
                }
                let Ok(configured) = server.host().parse::<std::net::SocketAddr>() else { continue };
                let moved = match server.addr() {
                    uniproxy_addr::Addr::Ip(now) => now != configured,
                    uniproxy_addr::Addr::Unix(_) => false,
                };
                if moved {
                    text.push_str(&format!("{}{} {} {}\n", uniproxy_admin::state_file::MOVED, backend.name, server.name(), server.host()));
                }
            }
        }
    }
    text.into_bytes()
}

/// Answers a request for the state, on a thread of its own: over the link to the master, or into
/// the file when there is no master. The receiver gets a message when the answer is out, so that
/// the process can wait for it before it ends.
pub(crate) fn answer() -> Receiver<()> {
    /// One answer after another: they go over one link, and the last one is the newest.
    static TURN: Mutex<()> = Mutex::new(());
    let (done, rx) = channel();
    let spawned = std::thread::Builder::new().name("uniproxy-state".into()).spawn(move || {
        let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
        let text = snapshot();
        match uniproxy_io::link::worker_end() {
            Some(fd) => {
                // A master that has taken its last answer from this worker has closed the link.
                if let Err(e) = uniproxy_io::link::send(fd, &Said::State(text)) && e.kind() != ErrorKind::BrokenPipe {
                    note!("warning: server state: the master did not take it: {e}");
                }
            }
            None if !text.is_empty() => {
                if let Some(keep) = KEEP.get() {
                    match store(&keep.path, &text) {
                        Ok(()) => note!("server state saved to {}", keep.path.display()),
                        Err(e) => note!("warning: server state {}: not saved: {e}", keep.path.display()),
                    }
                }
            }
            None => {}
        }
        let _ = done.send(());
    });
    if spawned.is_err() {
        note!("warning: server state: no thread to write it");
    }
    rx
}

/// Makes sure a file can be written in the directory of `path`, as the process that writes it is
/// about to need. Refused at start: a file that cannot be written is a mistake of the setup. `key` names it in
/// the configuration.
pub(crate) fn check_dir(key: &str, path: &Path) -> Result<(), String> {
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    uniproxy_io::file::check_dir_writable(path)
        .map_err(|e| format!("{key} {}: the directory {} is not writable: {e}", path.display(), dir.display()))
}

/// Writes `bytes` to `path` through an exclusive temporary file in the verified parent directory,
/// renamed over it with mode 0600. A link at `path` is replaced; as root no parent link of another
/// user is followed.
pub(crate) fn store(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    uniproxy_io::file::write_atomic_no_follow(path, bytes, 0o600, true)
}
