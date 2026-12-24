//! The life of the process: its pid file, signals, privileges, and a worker that outlives its
//! master.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use uniproxy_core::gate::Global;
use uniproxy_rt as rt;
use uniproxy_rt::note;

/// The pid file this process wrote (`run.pidfile`); [`remove_pidfile`] deletes it at exit.
static PIDFILE: OnceLock<std::path::PathBuf> = OnceLock::new();

/// Grace period of graceful shutdown (`run.hard_stop_after`), set once the configuration is read.
pub(crate) static HARD_STOP: OnceLock<Duration> = OnceLock::new();
/// The connections of the clients: the process ends when there are none left.
pub(crate) static CONNECTIONS: OnceLock<Arc<Global>> = OnceLock::new();

/// Writes this process's pid to `path` (overwriting it) and remembers the file for removal.
pub(crate) fn write_pidfile(path: &std::path::Path) -> Result<(), String> {
    std::fs::write(path, format!("{}\n", std::process::id()))
        .map_err(|e| format!("run.pidfile {}: {e}", path.display()))?;
    let _ = PIDFILE.set(path.to_path_buf());
    Ok(())
}

/// Removes the pid file this process wrote, if any. Also called before a forced exit, which
/// skips destructors.
pub(crate) fn remove_pidfile() {
    if let Some(p) = PIDFILE.get() {
        let _ = std::fs::remove_file(p);
    }
}

/// `run: { user, group, chroot }`: resolves the names (before any chroot) and drops all but `keep`.
/// Warns when the process stays root.
pub(crate) fn drop_privileges(run: &uniproxy_config::model::RunAs, keep: uniproxy_io::privs::Rights) -> Result<(), String> {
    use uniproxy_io::privs;
    if run.user.is_none() && run.group.is_none() && run.chroot.is_none() {
        if uniproxy_io::effective_uid() == 0 {
            note!(
                "warning: running as root. Set run: {{ user: uniproxy }} to drop root after \
                 the ports are open, or use a dedicated user with CAP_NET_BIND_SERVICE."
            );
        }
        return Ok(());
    }
    let user = run
        .user
        .as_deref()
        .map(privs::lookup_user)
        .transpose()
        .map_err(|e| format!("run.user: {e}"))?;
    let group = run
        .group
        .as_deref()
        .map(privs::lookup_group)
        .transpose()
        .map_err(|e| format!("run.group: {e}"))?;
    let shown = user.as_ref().map_or_else(
        || "the current user".to_string(),
        |u| format!("{} ({})", u.name, u.uid),
    );
    privs::drop_privileges(&privs::Drop {
        user,
        group,
        chroot: run.chroot.clone(),
        keep,
    })
    .map_err(|e| format!("run: {e}"))?;
    note!(
        "running as {shown}{}",
        run.chroot
            .as_ref()
            .map_or(String::new(), |c| format!(", chroot {}", c.display()))
    );
    Ok(())
}

/// The answer of the state that the first termination signal asks for, and the wait for it.
static ANSWER: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>> = std::sync::Mutex::new(None);

/// Ends the process here and now. A state that is being answered is given up to a second.
pub(crate) fn end(code: i32) -> ! {
    let answer = ANSWER.lock().ok().and_then(|mut a| a.take());
    if let Some(rx) = answer {
        let _ = rx.recv_timeout(Duration::from_secs(1));
    }
    remove_pidfile();
    note::flush();
    std::process::exit(code);
}

/// Graceful shutdown: on the first SIGTERM/SIGINT stop accepting, write the state of the servers
/// and let in-flight connections finish for up to `run.hard_stop_after` (30 s by default). A second
/// signal exits at once, unless this process has a master: the master ends its workers, and a
/// repeated signal to a worker is ignored.
pub(crate) fn install_signal_handling() {
    // Must happen before any other thread starts, so they all inherit the mask.
    if let Err(e) = uniproxy_io::signal::block_termination() {
        note!("warning: cannot block termination signals: {e}");
        return;
    }
    note::start_writer();
    let supervised = std::env::var_os(crate::supervisor::WORKER_ENV).is_some();
    std::thread::Builder::new()
        .name("uniproxy-signals".into())
        .spawn(move || {
            let mut began = false;
            loop {
                match uniproxy_io::signal::wait_termination() {
                    Ok(libc::SIGHUP) => {
                        note!("SIGHUP: reload is done by the master process (this one runs with --no-supervisor or as a worker)");
                    }
                    Ok(libc::SIGUSR1) => drop(crate::server_state::answer()),
                    Ok(sig) if began && supervised => {
                        note!("signal {sig} ignored: the master ends its workers");
                    }
                    Ok(_) if began => {
                        note!("second signal: exiting now");
                        end(1);
                    }
                    Ok(sig) => {
                        began = true;
                        note!("signal {sig}: graceful shutdown (another signal exits now)");
                        if let Ok(mut answer) = ANSWER.lock() {
                            *answer = Some(crate::server_state::answer());
                        }
                        rt::begin_shutdown();
                        spawn_grace_watch();
                    }
                    Err(_) => return,
                }
            }
        })
        .expect("signal thread");
}

/// Ends the process once its connections are gone, or after the grace period.
fn spawn_grace_watch() {
    std::thread::spawn(|| {
        let grace = HARD_STOP.get().copied().unwrap_or(uniproxy_config::model::DEFAULT_HARD_STOP_AFTER);
        let t = std::time::Instant::now();
        loop {
            let live = CONNECTIONS.get().map_or(0, |c| c.open());
            if live == 0 && rt::accept_loops() == 0 {
                note!("all connections finished; exiting");
                end(0);
            }
            if t.elapsed() >= grace {
                note!("{live} connection(s) still open after {grace:?}; exiting");
                end(0);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    });
}

/// A worker whose master is gone (killed) finishes its connections and exits, instead of
/// running unsupervised forever.
pub(crate) fn watch_master() {
    let master = uniproxy_io::inherit::parent_pid();
    std::thread::Builder::new()
        .name("uniproxy-master-watch".into())
        .spawn(move || {
            loop {
                std::thread::sleep(Duration::from_secs(1));
                if uniproxy_io::inherit::parent_pid() != master {
                    note!("the master process is gone: graceful shutdown");
                    let _ = uniproxy_io::inherit::kill(std::process::id(), libc::SIGTERM);
                    return;
                }
            }
        })
        .expect("master watch thread");
}
