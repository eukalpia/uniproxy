//! The counters across a restart (`stats_file` in the configuration; HAProxy's `stats-file`).
//!
//! The file is read while the services are built, before any request, and its values are the base
//! of the counters of this process. At a graceful stop the counters are written, after the last
//! words of the logs. A reload may write the old process's counters after the new one has read the
//! file: the new one then starts without them.

use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use uniproxy_core::overview::{self, Overview};
use uniproxy_rt::note;

/// What the process writes at its end: the file, and the registries of its counters.
static KEEP: OnceLock<Keep> = OnceLock::new();

struct Keep {
    path: PathBuf,
    overviews: Vec<Overview>,
}

/// The file of the configuration: a relative path is relative to the directory of the
/// configuration.
pub(crate) fn path_of(file: &Path, dir: Option<&Path>) -> PathBuf {
    match dir {
        Some(d) if file.is_relative() => d.join(file),
        _ => file.to_path_buf(),
    }
}

/// Reads the file into the counters of `overviews` and keeps them, to write at the stop. A file that
/// is missing changes nothing; one that is broken or too big is said about, and changes nothing else.
pub(crate) fn start(file: &Path, dir: Option<&Path>, overviews: Vec<Overview>) {
    let path = path_of(file, dir);
    match read(&path) {
        Ok(text) => {
            for warning in overview::preload_stats_file(&text, &overviews) {
                note!("warning: {warning}");
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => note!("warning: stats_file {}: {e}", path.display()),
    }
    let _ = KEEP.set(Keep { path, overviews });
}

/// The file is read up to one byte more than its largest size, so that the reader can refuse it.
/// Opened without blocking on a FIFO, following symbolic links to a regular file.
fn read(path: &Path) -> std::io::Result<String> {
    let mut text = String::new();
    uniproxy_io::file::open_regular_read(path)?
        .take(overview::STATS_FILE_MAX as u64 + 1)
        .read_to_string(&mut text)?;
    Ok(text)
}

/// Writes the counters to the file: into an exclusive temporary file next to it, which then takes
/// its place, so that a stop in the middle leaves the old file whole and no link is followed.
/// Does nothing without a file.
pub(crate) fn save() {
    let Some(keep) = KEEP.get() else { return };
    let text = overview::stats_file(&keep.overviews);
    if let Err(e) = save_to(&keep.path, &text) {
        note!("warning: stats_file {}: cannot write: {e}", keep.path.display());
    }
}

fn save_to(path: &Path, text: &str) -> std::io::Result<()> {
    uniproxy_io::file::write_atomic_no_follow(path, text.as_bytes(), 0o600, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::Command;
    use std::sync::mpsc;
    use std::time::Duration;

    struct Dir(PathBuf);

    impl Dir {
        fn new(tag: &str) -> Dir {
            let d = std::env::temp_dir().join(format!("uniproxy-stats-file-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&d);
            fs::create_dir_all(&d).unwrap();
            Dir(d)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn planted_temp_symlink_is_not_followed_when_saving() {
        let dir = Dir::new("symlink");
        let victim = dir.0.join("victim");
        fs::write(&victim, "untouched\n").unwrap();
        let path = dir.0.join("stats.txt");
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(format!(".tmp{}", std::process::id()));
        std::os::unix::fs::symlink(&victim, &tmp).unwrap();

        save_to(&path, "new stats\n").unwrap();
        assert_eq!(fs::read_to_string(&victim).unwrap(), "untouched\n");
        assert_eq!(fs::read_to_string(&path).unwrap(), "new stats\n");
    }

    #[test]
    fn fifo_does_not_block_on_read() {
        let dir = Dir::new("fifo");
        let fifo = dir.0.join("stats.fifo");
        assert!(Command::new("mkfifo").arg(&fifo).status().unwrap().success());
        let (tx, rx) = mpsc::channel();
        let path = fifo.clone();
        std::thread::spawn(move || {
            let _ = tx.send(read(&path).is_err());
        });
        let refused = rx.recv_timeout(Duration::from_secs(2)).expect("read hung on a FIFO");
        assert!(refused, "a FIFO was accepted as a stats file");
    }

    #[test]
    fn read_follows_symlink_to_regular_file() {
        let dir = Dir::new("read-symlink");
        let release = dir.0.join("releases/42");
        fs::create_dir_all(&release).unwrap();
        fs::write(release.join("stats.txt"), "ok\n").unwrap();
        let current = dir.0.join("current");
        std::os::unix::fs::symlink(&release, &current).unwrap();
        assert_eq!(read(&current.join("stats.txt")).unwrap(), "ok\n");
    }
}
