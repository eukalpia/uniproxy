//! The life of the process: its pid file, signals, privileges, and a worker that outlives its
//! master.

use std::sync::{Arc, Mutex, OnceLock, PoisonError};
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

/// Writes this process's pid to `path` and remembers the file for removal. The pid goes to a new
/// file beside `path`, which then replaces `path`: a link at `path` is replaced, not followed.
pub(crate) fn write_pidfile(path: &std::path::Path) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let fail = |e: std::io::Error| format!("run.pidfile {}: {e}", path.display());
    let name = path.file_name().ok_or_else(|| format!("run.pidfile {}: not a file name", path.display()))?;
    let mut temp_name = name.to_os_string();
    temp_name.push(format!(".{}.tmp", std::process::id()));
    let temp = path.with_file_name(temp_name);
    // One that was left behind, or that somebody has put there. `create_new` fails on any name that
    // exists, a link included: nothing is written through it.
    let _ = std::fs::remove_file(&temp);
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).open(&temp).map_err(fail)?;
    let written = file.write_all(format!("{}\n", std::process::id()).as_bytes());
    drop(file);
    if let Err(e) = written.and_then(|()| std::fs::rename(&temp, path)) {
        let _ = std::fs::remove_file(&temp);
        return Err(fail(e));
    }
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

type LastWord = Box<dyn FnOnce() + Send>;

/// What has to be done before the process ends: lines of the logs are on their way.
static LAST_WORDS: Mutex<Vec<LastWord>> = Mutex::new(Vec::new());

/// `word` is done when the process ends in good order. It may take a second or two, not more.
pub(crate) fn at_the_end(word: impl FnOnce() + Send + 'static) {
    LAST_WORDS.lock().unwrap_or_else(PoisonError::into_inner).push(Box::new(word));
}

/// Nobody waits for long: a disk or a server that takes nothing does not keep the process.
fn say_last_words() {
    let words = std::mem::take(&mut *LAST_WORDS.lock().unwrap_or_else(PoisonError::into_inner));
    let (done, all_done) = std::sync::mpsc::channel::<()>();
    for word in words {
        let done = done.clone();
        std::thread::spawn(move || {
            word();
            drop(done);
        });
    }
    drop(done);
    // An error: the last one is done.
    let _ = all_done.recv_timeout(Duration::from_secs(2));
}

/// Ends the process here and now. A state that is being answered is given up to a second.
pub(crate) fn end(code: i32) -> ! {
    let answer = ANSWER.lock().ok().and_then(|mut a| a.take());
    if let Some(rx) = answer {
        let _ = rx.recv_timeout(Duration::from_secs(1));
    }
    if code == 0 {
        say_last_words();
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

#[cfg(test)]
mod tests {
    use super::write_pidfile;

    /// An empty directory under `$TMPDIR`, removed when the test ends.
    struct Dir(std::path::PathBuf);

    impl Dir {
        fn new(name: &str) -> Dir {
            let dir = std::env::temp_dir().join(format!("uniproxy-pidfile-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Dir(dir)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_pid_is_written_and_no_temporary_file_is_left() {
        let dir = Dir::new("plain");
        let dir = &dir.0;
        let path = dir.join("uniproxy.pid");
        std::fs::write(&path, "old\n").unwrap();
        write_pidfile(&path).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), format!("{}\n", std::process::id()));
        let names: Vec<_> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names.len(), 1, "{names:?}");
    }

    #[test]
    fn a_link_at_the_path_is_replaced_and_its_target_is_not_written() {
        let dir = Dir::new("link");
        let dir = &dir.0;
        let target = dir.join("victim");
        std::fs::write(&target, "untouched\n").unwrap();
        let path = dir.join("uniproxy.pid");
        std::os::unix::fs::symlink(&target, &path).unwrap();
        write_pidfile(&path).unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched\n");
        assert!(!std::fs::symlink_metadata(&path).unwrap().file_type().is_symlink());
    }

    #[test]
    fn a_planted_temporary_name_is_not_written_through() {
        let dir = Dir::new("planted");
        let dir = &dir.0;
        let target = dir.join("victim");
        std::fs::write(&target, "untouched\n").unwrap();
        let path = dir.join("uniproxy.pid");
        let temp = dir.join(format!("uniproxy.pid.{}.tmp", std::process::id()));
        std::os::unix::fs::symlink(&target, &temp).unwrap();
        write_pidfile(&path).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), format!("{}\n", std::process::id()));
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched\n");
    }
}
