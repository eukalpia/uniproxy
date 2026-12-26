//! The life of the process: its pid file, signals, privileges, and a worker that outlives its
//! master.

use std::os::unix::fs::FileExt;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use uniproxy_core::gate::Global;
use uniproxy_rt as rt;
use uniproxy_rt::note;

/// The pid file this process wrote (`run.pidfile`); [`remove_pidfile`] deletes it at exit.
static PIDFILE: OnceLock<PidFile> = OnceLock::new();

struct PidFile {
    path: std::path::PathBuf,
    /// Held, for this process may be another user at its end, or in a chroot.
    file: std::fs::File,
}

/// Grace period of graceful shutdown (`run.hard_stop_after`), set once the configuration is read.
pub(crate) static HARD_STOP: OnceLock<Duration> = OnceLock::new();
/// The connections of the clients: the process ends when there are none left.
pub(crate) static CONNECTIONS: OnceLock<Arc<Global>> = OnceLock::new();

/// Writes this process's pid to `path` and remembers the file for removal. The pid goes to a new
/// file beside `path`, which then replaces `path`: a link at `path` is replaced, not followed, and
/// as root no parent link of another user is followed.
pub(crate) fn write_pidfile(path: &std::path::Path) -> Result<(), String> {
    let _ = PIDFILE.set(PidFile::write(path)?);
    Ok(())
}

impl PidFile {
    fn write(path: &std::path::Path) -> Result<PidFile, String> {
        let file = uniproxy_io::file::write_atomic_and_hold(path, body_of_pidfile().as_bytes(), 0o644);
        Ok(PidFile { path: path.to_path_buf(), file: file.map_err(|e| format!("run.pidfile {}: {e}", path.display()))? })
    }

    /// Without the right to remove it, or the way to it, the file stays, but the number is taken out: that will be
    /// somebody else's one day. Another number, which somebody has written since, is left alone.
    fn remove(&self) {
        let body = body_of_pidfile();
        if uniproxy_io::file::remove_if_it_holds(&self.path, body.as_bytes()).unwrap_or(false) {
            return;
        }
        let mut held = vec![0; body.len() + 1];
        if self.file.read_at(&mut held, 0).is_ok_and(|n| held[..n] == *body.as_bytes()) {
            let _ = self.file.set_len(0);
        }
    }
}

fn body_of_pidfile() -> String {
    format!("{}\n", std::process::id())
}

/// Whether a pid file can be written there, told before anything else is done.
pub(crate) fn check_pidfile(path: &std::path::Path) -> Result<(), String> {
    uniproxy_io::file::check_dir_writable(path).map_err(|e| format!("run.pidfile {}: {e}", path.display()))
}

/// Removes the pid file this process wrote, if any, and if it is not of another process by now. Also
/// called before a forced exit, which skips destructors.
pub(crate) fn remove_pidfile() {
    if let Some(file) = PIDFILE.get() {
        file.remove();
    }
}

/// `run: { user, group }`: who this process will be.
pub(crate) fn identity(run: &uniproxy_config::model::RunAs) -> Result<(Option<uniproxy_io::privs::Account>, Option<u32>), String> {
    use uniproxy_io::privs;
    let user = run.user.as_deref().map(privs::lookup_user).transpose().map_err(|e| format!("run.user: {e}"))?;
    let group = run.group.as_deref().map(privs::lookup_group).transpose().map_err(|e| format!("run.group: {e}"))?;
    Ok((user, group))
}

/// The user and the group whom files belong to that are made for this process as it will run. `None`: as
/// it runs now.
pub(crate) fn owner(run: &uniproxy_config::model::RunAs) -> Result<Option<(u32, u32)>, String> {
    let (user, group) = identity(run)?;
    Ok(user.map(|user| (user.uid, group.unwrap_or(user.gid))))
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
    let (user, group) = identity(run)?;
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

/// What has to be done before the process ends: lines of the logs are on their way. First and after it.
static LAST_WORDS: Mutex<[Vec<LastWord>; 2]> = Mutex::new([Vec::new(), Vec::new()]);

/// `word` is done when the process ends in good order. It may take a second or two, not more.
pub(crate) fn at_the_end(word: impl FnOnce() + Send + 'static) {
    LAST_WORDS.lock().unwrap_or_else(PoisonError::into_inner)[0].push(Box::new(word));
}

/// The same when all of [`at_the_end`] is done: for what the logs write to with their last words.
pub(crate) fn after_the_logs(word: impl FnOnce() + Send + 'static) {
    LAST_WORDS.lock().unwrap_or_else(PoisonError::into_inner)[1].push(Box::new(word));
}

fn say_last_words() {
    let words = std::mem::take(&mut *LAST_WORDS.lock().unwrap_or_else(PoisonError::into_inner));
    words.into_iter().filter(|words| !words.is_empty()).for_each(say);
}

/// Nobody waits for long: a disk or a server that takes nothing does not keep the process.
fn say(words: Vec<LastWord>) {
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
    uniproxy_io::program::end_all();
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
                    Ok(libc::SIGHUP | libc::SIGUSR2) => {
                        note!("a signal to reload: it is done by the master process (this one runs with --no-supervisor or as a worker)");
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
            if crate::master_cli::line::is_hurried() {
                note!("the master does not wait for {live} connection(s); exiting");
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

/// Set by the master for a worker that takes the place of one that has crashed.
pub(crate) const CRASH_ENV: &str = "UNIPROXY_AFTER_CRASH";

/// Whether this worker takes the place of one that has crashed. Nobody is there then who could put
/// something right, and the clients wait. So what a worker only writes to or tells others of (logs,
/// statistics) does not keep it from serving if it is not there: it says so and tries again. At a start and
/// at a reload the same thing is an error.
pub(crate) fn after_crash() -> bool {
    static IS: OnceLock<bool> = OnceLock::new();
    *IS.get_or_init(|| std::env::var_os(CRASH_ENV).is_some())
}

/// What `after_crash` lets pass.
pub(crate) fn unless_after_crash(done: Result<(), String>) -> Result<(), String> {
    match done {
        Err(e) if after_crash() => {
            note!("warning: {e}; going on without it");
            Ok(())
        }
        done => done,
    }
}

/// The master tells every worker its pid. By the time that a worker asks for its parent the master may be
/// dead, and then it would look after somebody else.
pub(crate) const MASTER_PID_ENV: &str = "UNIPROXY_MASTER_PID";

/// A worker whose master is gone (killed) finishes its connections and exits, instead of
/// running unsupervised forever. One whose master is gone already does not start.
pub(crate) fn watch_master() -> Result<(), String> {
    let parent = uniproxy_io::inherit::parent_pid;
    // (A master of an older version does not tell.)
    let master = std::env::var(MASTER_PID_ENV).ok().and_then(|pid| pid.parse().ok()).unwrap_or_else(parent);
    if parent() != master {
        return Err("the master process is gone".into());
    }
    std::thread::Builder::new()
        .name("uniproxy-master-watch".into())
        .spawn(move || {
            loop {
                std::thread::sleep(Duration::from_secs(1));
                if parent() != master {
                    note!("the master process is gone: graceful shutdown");
                    let _ = uniproxy_io::inherit::kill(std::process::id(), libc::SIGTERM);
                    return;
                }
            }
        })
        .map(drop)
        .map_err(|e| format!("no thread to watch the master: {e}"))
}

#[cfg(test)]
mod tests {
    use super::{PidFile, write_pidfile};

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
    fn at_the_end_no_number_is_left_behind() {
        use std::os::unix::fs::PermissionsExt;
        let dir = Dir::new("end");
        let path = dir.0.join("uniproxy.pid");
        PidFile::write(&path).unwrap().remove();
        assert!(!path.exists());
        // It cannot be found any more, as from within a chroot.
        let (file, elsewhere) = (PidFile::write(&path).unwrap(), dir.0.join("elsewhere"));
        std::fs::rename(&path, &elsewhere).unwrap();
        file.remove();
        assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "");
        // It may not be removed. (Root may remove everything.)
        let file = PidFile::write(&path).unwrap();
        std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o500)).unwrap();
        file.remove();
        std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap_or_default(), "");
        // Another number in it stays, and so does the file of another process.
        let file = PidFile::write(&path).unwrap();
        std::fs::write(&path, "1\n").unwrap();
        file.remove();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "1\n");
        let file = PidFile::write(&path).unwrap();
        std::fs::write(dir.0.join("new"), "1\n").unwrap();
        std::fs::rename(dir.0.join("new"), &path).unwrap();
        file.remove();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "1\n");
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
