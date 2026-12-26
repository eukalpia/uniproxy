//! A program that works for the proxy for a moment: the check of a server by a command of the operator.
//!
//! It is started directly, without a shell, and gets nothing of this process but its user and its
//! directory: no open file (its own three are `/dev/null`), no blocked signal, and of the environment
//! only what the caller names. It is the first of a process group of its own, so that all that it
//! starts is ended together with it. (One that makes a session of its own has left the group.)

use std::ffi::{CString, OsStr};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr::null_mut;
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::inherit::has_ended;

/// How a program has ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    Code(i32),
    /// This signal has ended it.
    Signal(i32),
}

/// A program that runs, or has ended and has not been [asked](Program::ended) yet. It is killed when this is
/// dropped.
#[derive(Debug)]
pub struct Program {
    pid: libc::pid_t,
    /// Its number may belong to another one by now.
    gone: bool,
}

/// Those that run.
#[derive(Default)]
struct Running {
    all: Vec<libc::pid_t>,
    /// Those that nobody will ask any more. They have been killed, and wait to be forgotten.
    left: Vec<libc::pid_t>,
    /// [`end_all`] was called: no others are started.
    over: bool,
}

static RUNNING: Mutex<Running> = Mutex::new(Running { all: Vec::new(), left: Vec::new(), over: false });

fn running() -> MutexGuard<'static, Running> {
    RUNNING.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Kills all that have been started here, and what they have started: the process ends.
pub fn end_all() {
    let mut running = running();
    running.over = true;
    running.all.iter().for_each(|pid| signal_group(*pid, libc::SIGKILL));
}

fn signal_group(pid: libc::pid_t, sig: libc::c_int) {
    // SAFETY: plain syscall. (That there is nobody any more is no error here.)
    unsafe { libc::kill(-pid, sig) };
}

/// Takes what the system still knows of `pid`, which is a child of ours, if it has ended.
fn reap(pid: libc::pid_t) -> Option<End> {
    let mut status = 0;
    // SAFETY: `status` is writable.
    if unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) } != pid {
        return None;
    }
    Some(match libc::WIFSIGNALED(status) {
        true => End::Signal(libc::WTERMSIG(status)),
        false => End::Code(libc::WEXITSTATUS(status)),
    })
}

/// No program that this thread starts gets more rights than it has.
fn keep_rights() -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let (on, none): (libc::c_ulong, libc::c_ulong) = (1, 0);
        // SAFETY: this option takes numbers.
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, on, none, none, none) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn no_zero(text: &OsStr) -> io::Result<CString> {
    CString::new(text.as_bytes()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a zero byte in an argument"))
}

fn result(code: libc::c_int) -> io::Result<()> {
    if code == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(code)) }
}

/// The settings of a new process, freed when dropped.
struct Settings {
    attr: libc::posix_spawnattr_t,
    files: libc::posix_spawn_file_actions_t,
}

impl Settings {
    fn new() -> io::Result<Settings> {
        // SAFETY: both are structures or pointers of the C library for which zero is a valid value, and the
        // next two calls fill them. They are not moved while something points into them.
        let mut new: Settings = unsafe { std::mem::zeroed() };
        // SAFETY: an out-parameter.
        result(unsafe { libc::posix_spawnattr_init(&mut new.attr) })?;
        // SAFETY: an out-parameter.
        let made = result(unsafe { libc::posix_spawn_file_actions_init(&mut new.files) });
        if let Err(e) = made {
            // SAFETY: it was filled above, and `new` is not dropped as one.
            unsafe { libc::posix_spawnattr_destroy(&mut new.attr) };
            std::mem::forget(new);
            return Err(e);
        }
        Ok(new)
    }

    fn fill(&mut self) -> io::Result<()> {
        #[cfg(target_os = "macos")]
        const ONLY_THESE_FILES: libc::c_int = libc::POSIX_SPAWN_CLOEXEC_DEFAULT;
        // (All that is open here is marked to be closed.)
        #[cfg(not(target_os = "macos"))]
        const ONLY_THESE_FILES: libc::c_int = 0;
        let flags = libc::POSIX_SPAWN_SETPGROUP as libc::c_int | libc::POSIX_SPAWN_SETSIGMASK as libc::c_int | libc::POSIX_SPAWN_SETSIGDEF as libc::c_int | ONLY_THESE_FILES;
        // SAFETY: sets of signals of our own, for which zero is a valid value and which are filled before
        // they are read.
        let (mut none, mut usual): (libc::sigset_t, libc::sigset_t) = unsafe { (std::mem::zeroed(), std::mem::zeroed()) };
        // SAFETY: valid sets, and attributes that `new` has filled. The numbers are signals.
        unsafe {
            libc::sigemptyset(&mut none);
            libc::sigemptyset(&mut usual);
            for sig in [libc::SIGPIPE, libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGCHLD, libc::SIGUSR1, libc::SIGUSR2] {
                libc::sigaddset(&mut usual, sig);
            }
            result(libc::posix_spawnattr_setflags(&mut self.attr, flags as libc::c_short))?;
            result(libc::posix_spawnattr_setpgroup(&mut self.attr, 0))?;
            result(libc::posix_spawnattr_setsigmask(&mut self.attr, &none))?;
            result(libc::posix_spawnattr_setsigdefault(&mut self.attr, &usual))?;
        }
        for (number, how) in [(0, libc::O_RDONLY), (1, libc::O_WRONLY), (2, libc::O_WRONLY)] {
            // SAFETY: file actions that `new` has filled, and a static C string, which is copied.
            result(unsafe { libc::posix_spawn_file_actions_addopen(&mut self.files, number, c"/dev/null".as_ptr(), how, 0) })?;
        }
        Ok(())
    }
}

impl Drop for Settings {
    fn drop(&mut self) {
        // SAFETY: `new` has filled both.
        unsafe {
            libc::posix_spawn_file_actions_destroy(&mut self.files);
            libc::posix_spawnattr_destroy(&mut self.attr);
        }
    }
}

impl Program {
    /// Starts `file` with `args`, the first of which is its name, and with `env` as its environment. Waits
    /// until the system has read the file: not for an event loop.
    ///
    /// Unless it `may_rise`, neither it nor what it starts gets more rights than this process has, whatever
    /// its file says (setuid, capabilities). Linux alone can be asked for that. It holds for the calling
    /// thread from then on as well.
    pub fn start(file: &Path, args: &[&OsStr], env: &[(&OsStr, &OsStr)], may_rise: bool) -> io::Result<Program> {
        let path = no_zero(file.as_os_str())?;
        let args = args.iter().map(|a| no_zero(a)).collect::<io::Result<Vec<_>>>()?;
        let env = env.iter().map(|(name, value)| no_zero(OsStr::from_bytes(&[name.as_bytes(), b"=", value.as_bytes()].concat())));
        let env = env.collect::<io::Result<Vec<_>>>()?;
        let ends_with_null = |list: &[CString]| list.iter().map(|s| s.as_ptr().cast_mut()).chain([null_mut()]).collect::<Vec<_>>();
        let (argv, envp) = (ends_with_null(&args), ends_with_null(&env));
        if !may_rise {
            keep_rights()?;
        }
        let mut settings = Settings::new()?;
        settings.fill()?;
        {
            let mut running = running();
            if running.over {
                return Err(io::Error::other("the process ends"));
            }
            running.left.retain(|pid| reap(*pid).is_none());
        }
        let mut pid = 0;
        // SAFETY: C strings and lists of them that end with a null pointer and live until the call is over;
        // settings that have been filled; `pid` is writable.
        result(unsafe { libc::posix_spawn(&mut pid, path.as_ptr(), &settings.files, &settings.attr, argv.as_ptr(), envp.as_ptr()) })?;
        let mut running = running();
        running.all.push(pid);
        if running.over {
            signal_group(pid, libc::SIGKILL);
        }
        Ok(Program { pid, gone: false })
    }

    /// How it has ended, if it has. What it has started and left behind is killed then. Does not wait.
    pub fn ended(&mut self) -> Option<End> {
        // (It is looked at before it is forgotten: until then its number is that of its group and of
        // nobody else.)
        if self.gone || !has_ended(self.pid as u32) {
            return None;
        }
        signal_group(self.pid, libc::SIGKILL);
        let end = reap(self.pid);
        self.gone = true;
        running().all.retain(|pid| *pid != self.pid);
        // (Nobody but this one asks for it.)
        Some(end.unwrap_or(End::Code(-1)))
    }

    /// Asks it and all of its group to end.
    pub fn ask_to_end(&self) {
        self.signal(libc::SIGTERM);
    }

    /// Ends them. [`Program::ended`] says when it is done.
    pub fn kill(&self) {
        self.signal(libc::SIGKILL);
    }

    fn signal(&self, sig: libc::c_int) {
        if !self.gone {
            signal_group(self.pid, sig);
        }
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        if self.gone {
            return;
        }
        self.kill();
        let mut running = running();
        running.all.retain(|pid| *pid != self.pid);
        if reap(self.pid).is_none() {
            running.left.push(self.pid);
        }
    }
}
