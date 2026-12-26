//! The access log file. Root opens it before it drops its rights, so the open leads only to the file
//! that the operator named.

use std::fs::File;
use std::io::{self, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// How often it is looked whether the name is of another file now.
const LOOK: Duration = Duration::from_secs(1);

/// The file with a name, whichever that is: when `logrotate` has moved it away, the log goes on in a
/// new one, and nobody has to say so.
pub(crate) struct LogFile {
    path: PathBuf,
    /// False: it stays with the file that it has opened, whatever becomes of the name.
    follows: bool,
    /// `None`: it could not be opened, and is tried again with every write.
    file: Option<File>,
    /// Device and number of a regular file with a name of its own. The others stay what they are.
    id: Option<(u64, u64)>,
    looked: Instant,
    /// What was written last ends a line: a line is not divided between two files.
    is_whole: bool,
    /// The operator knows that the new file with the name cannot be opened.
    is_told: bool,
}

impl LogFile {
    pub(crate) fn open(path: &Path, follows: bool) -> io::Result<LogFile> {
        let mut log = LogFile::closed(path, follows);
        log.reopen()?;
        Ok(log)
    }

    /// One that is opened when something is written.
    pub(crate) fn closed(path: &Path, follows: bool) -> LogFile {
        LogFile { path: path.to_owned(), follows, id: None, file: None, looked: Instant::now(), is_whole: true, is_told: false }
    }

    fn reopen(&mut self) -> io::Result<()> {
        let file = open(&self.path)?;
        // Another name for what the process has already is never moved away.
        self.id = if !self.follows || is_linked(&self.path) { None } else { id(&file)? };
        (self.file, self.is_told) = (Some(file), false);
        Ok(())
    }

    fn follow(&mut self) {
        if self.id.is_none() || !self.is_whole || self.looked.elapsed() < LOOK {
            return;
        }
        self.looked = Instant::now();
        let there = std::fs::symlink_metadata(&self.path).ok().map(|m| (m.dev(), m.ino()));
        // Without the right to open a new one the old one is better than nothing.
        if there != self.id
            && let Err(e) = self.reopen()
            && !std::mem::replace(&mut self.is_told, true)
        {
            let _ = io::stderr().write_all(format!("uniproxy: the log goes on in the old file, for a new one cannot be opened: {e}\n").as_bytes());
        }
    }
}

fn id(file: &File) -> io::Result<Option<(u64, u64)>> {
    let m = file.metadata()?;
    Ok(m.is_file().then(|| (m.dev(), m.ino())))
}

impl Write for LogFile {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.follow();
        if self.file.is_none() {
            self.reopen()?;
        }
        let n = self.file.as_mut().ok_or(io::ErrorKind::NotFound)?.write(bytes)?;
        self.is_whole = bytes[..n].last().map_or(self.is_whole, |b| *b == b'\n');
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.as_mut().map_or(Ok(()), File::flush)
    }
}

/// Names that the system links elsewhere, and that operators name on purpose: in a container
/// `/dev/stdout` is a link to the descriptor of the process. Nobody but root can put them there.
const LINKED_NAMES: [&str; 3] = ["/dev/stdout", "/dev/stderr", "/dev/null"];

fn is_linked(path: &Path) -> bool {
    LINKED_NAMES.iter().any(|name| path == Path::new(name))
}

/// Opens `path` for appending, and creates it with mode 0640. Parent links owned by another user
/// are refused when running as root; the last name is not followed when it is a link, unless it is
/// one of [`LINKED_NAMES`]. What opens must be a regular file, a character device or a pipe.
fn open(path: &Path) -> io::Result<File> {
    let linked = is_linked(path);
    let file = uniproxy_io::file::open_append_no_follow(path, 0o640, linked).map_err(|e| match e.raw_os_error() {
        Some(libc::ELOOP) if !linked => io::Error::other(format!("{}: this is a link: name the file itself", path.display())),
        _ => io::Error::new(e.kind(), format!("{}: {e}", path.display())),
    })?;
    // The type of the open file, not of the name: nothing can be swapped in between.
    let kind = file.metadata()?.file_type();
    if kind.is_file() || kind.is_char_device() || kind.is_fifo() {
        return Ok(file);
    }
    Err(io::Error::other(format!("{}: not a regular file, a character device or a pipe", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// This test starts itself again with its output in a file.
    #[test]
    fn standard_output_in_a_file_is_opened_once() {
        const CHILD: &str = "UNIPROXY_LOG_TEST_STDOUT";
        if std::env::var_os(CHILD).is_some() {
            let mut log = LogFile::open(Path::new("/dev/stdout"), true).unwrap();
            let is_file = log.file.as_ref().unwrap().metadata().unwrap().is_file();
            let number = |log: &LogFile| std::os::fd::AsRawFd::as_raw_fd(log.file.as_ref().unwrap());
            let before = number(&log);
            log.looked = Instant::now().checked_sub(2 * LOOK).unwrap();
            let kept = File::open("/dev/null").unwrap();
            log.write_all(b"a line of the log\n").unwrap();
            drop(kept);
            assert!(is_file && number(&log) == before && log.id.is_none());
            return;
        }
        let path = std::env::temp_dir().join(format!("uniproxy-log-stdout-{}", std::process::id()));
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child.args(["--exact", "file::tests::standard_output_in_a_file_is_opened_once", "--nocapture"]).env(CHILD, "1");
        // (To the end of it, as a shell does with `>>`: the child has two ways to the file on Linux.)
        let output = std::fs::OpenOptions::new().create(true).append(true).open(&path).unwrap();
        let status = child.stdout(output).status().unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(status.success() && text.contains("a line of the log"), "{text}");
    }
}
