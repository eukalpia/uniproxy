//! The state of the servers across a reload and a restart (`server_state` in the configuration;
//! HAProxy's `server-state-file`).
//!
//! A process reads the file while it builds its services, before any check or request, and before
//! it drops its rights or enters a chroot. The file is written by the master, never by a worker:
//! a worker answers over its link (see `uniproxy_io::link`) with the text of its state. At a
//! reload the master asks the running worker before it starts the new one, so the new one reads
//! what the old one had; at a stop the worker answers without being asked. In between the master
//! asks every few seconds and writes what has changed, for a crash gives no time to. A worker
//! without a master (`--no-supervisor`) writes the file itself, when it stops.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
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

/// Reads the file into the servers of `overviews` and keeps them, to answer for the file when the
/// process stops or is replaced. A file that is missing, broken or too big changes nothing but
/// what the warnings say. `tasks` are the health checks of each pool: they give the thresholds.
pub(crate) fn start(config: &ServerStateFile, dir: Option<&Path>, overviews: Vec<Overview>, tasks: &[(Arc<Pool>, Checks)]) {
    let path = path_of(config, dir);
    load(&path, None, &overviews, tasks);
    let _ = KEEP.set(Keep { path, save: config.save, overviews });
}

/// The routes and TCP pools with a state file of their own (`server_state`): each file is read into
/// the servers of its own pool, by its statistics name. They are read only; the process does not
/// write them.
pub(crate) fn start_pools(files: &[(String, std::path::PathBuf)], dir: Option<&Path>, overviews: &[Overview], tasks: &[(Arc<Pool>, Checks)]) {
    for (name, file) in files {
        let path = match dir {
            Some(d) if file.is_relative() => d.join(file),
            _ => file.clone(),
        };
        load(&path, Some(name), overviews, tasks);
    }
}

/// Reads `path` and applies it to the servers of the backend `only` (all when `None`). A file that
/// is missing, broken or too big changes nothing but what the warnings say.
fn load(path: &Path, only: Option<&str>, overviews: &[Overview], tasks: &[(Arc<Pool>, Checks)]) {
    match read(path) {
        Ok(None) => note!("server state: {} does not exist yet; the servers start as configured", path.display()),
        Err(e) => note!("warning: server state {}: {e}; the servers start as configured", path.display()),
        Ok(Some((bytes, age))) => match state_file::read(&bytes) {
            Ok(file) => apply_file(path, &file, age, overviews, tasks, only),
            Err(Refused::Empty) => note!("server state {}: the file is empty", path.display()),
            Err(Refused::Version) => note!("warning: server state {}: not a version 1 state file; ignored", path.display()),
            Err(Refused::TooBig) => note!("warning: server state {}: bigger than {MAX_FILE} bytes; ignored", path.display()),
        },
    }
}

/// Applies the lines of `file`, written `age` ago, to the servers of the backend `only` (all when
/// `None`), and tells what did not apply.
fn apply_file(path: &Path, file: &StateFile, age: Duration, overviews: &[Overview], tasks: &[(Arc<Pool>, Checks)], only: Option<&str>) {
    if file.broken > 0 {
        note!("warning: server state {}: {} line(s) not valid, skipped", path.display(), file.broken);
    }
    let rows: HashMap<(String, String), &ServerState> = file.rows.iter().map(|r| ((r.be_name.clone(), r.srv_name.clone()), r)).collect();
    let by_pool: HashMap<*const Pool, &Checks> = tasks.iter().map(|(pool, c)| (Arc::as_ptr(pool), c)).collect();
    let mut used = HashSet::new();
    for overview in overviews {
        for backend in overview.backends.iter().filter(|b| only.is_none_or(|n| b.name == n)) {
            let checks = by_pool.get(&Arc::as_ptr(&backend.pool)).copied();
            let servers = backend.pool.servers();
            for (i, server) in servers.iter().enumerate() {
                let key = (backend.name.clone(), server.name().to_owned());
                let Some(row) = rows.get(&key) else { continue };
                used.insert(key.clone());
                let check = checks.and_then(|c| c.of(i)).map(|p| (p.rise, p.fall));
                // A literal address the operator moved counts only while the configuration still
                // has the address it had when the move was saved.
                let host = server.host();
                let literal = host.parse::<std::net::SocketAddr>().is_ok();
                let mut state = saved(row);
                state.since_change = state.since_change.saturating_add(age.as_secs());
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
        addr: row.srv_addr.parse().ok(),
        port: row.srv_port,
    }
}

/// The whole file and how long ago it was written, or `None` when there is none. Only a regular file is read: a directory or a
/// FIFO in its place is an error, and a FIFO is never opened.
fn read(path: &Path) -> Result<Option<(Vec<u8>, Duration)>, String> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    if !meta.is_file() {
        return Err("it is not a regular file".into());
    }
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|f| f.take(MAX_FILE as u64 + 1).read_to_end(&mut bytes))
        .map_err(|e| e.to_string())?;
    let age = meta.modified().ok().and_then(|t| t.elapsed().ok()).unwrap_or_default();
    Ok(Some((bytes, age)))
}

/// The text of this process's state: what `show servers state` shows, and a `# moved` line for each
/// literal address that differs from the configuration. Empty when it keeps no file.
fn snapshot() -> Vec<u8> {
    let Some(keep) = KEEP.get().filter(|k| k.save) else { return Vec::new() };
    let mut text = uniproxy_admin::server_state_text(&keep.overviews);
    for overview in &keep.overviews {
        for backend in &overview.backends {
            for server in backend.pool.servers().iter() {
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
/// about to need. Refused at start: a file that cannot be written is a mistake of the setup.
pub(crate) fn check_dir(path: &Path) -> Result<(), String> {
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    let probe = dir.join(format!(".uniproxy-state-check.{}", std::process::id()));
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&probe)
        .and_then(|_| fs::remove_file(&probe))
        .map_err(|e| format!("server_state.file {}: the directory {} is not writable: {e}", path.display(), dir.display()))
}

/// Writes `bytes` to `path` through a file of its own in the same directory, renamed over it. The
/// temporary name has the pid, the time and a counter in it, so a file that a crash left behind
/// (or one a previous start of the same pid left) never stands in its way. The file is created new,
/// which never follows a symlink in its place, with mode 0600; a symlink at `path` is replaced.
pub(crate) fn store(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    static COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    let name = path.file_name().ok_or_else(|| std::io::Error::new(ErrorKind::InvalidInput, "no file name"))?;
    let mut tries = 0;
    let (tmp, mut file) = loop {
        let n = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let tmp = dir.join(format!(".{}.{:x}.{nanos:x}.{n:x}.tmp", name.to_string_lossy(), std::process::id()));
        match OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp) {
            Ok(file) => break (tmp, file),
            Err(e) if e.kind() == ErrorKind::AlreadyExists && tries < 8 => tries += 1,
            Err(e) => return Err(e),
        }
    };
    // From here on the temporary file is ours: a failure leaves no file of ours behind.
    let written = file.write_all(bytes).and_then(|()| file.sync_all()).and_then(|()| fs::rename(&tmp, path));
    drop(file);
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    written
}
