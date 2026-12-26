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
    /// `None`: it could not be opened, and is tried again with every write.
    file: Option<File>,
    /// Device and number of a regular file. The others stay what they are.
    id: Option<(u64, u64)>,
    looked: Instant,
    /// What was written last ends a line: a line is not divided between two files.
    is_whole: bool,
    /// The operator knows that the new file with the name cannot be opened.
    is_told: bool,
}

impl LogFile {
    pub(crate) fn open(path: &Path) -> io::Result<LogFile> {
        let mut log = LogFile::closed(path);
        log.reopen()?;
        Ok(log)
    }

    /// One that is opened when something is written.
    pub(crate) fn closed(path: &Path) -> LogFile {
        LogFile { path: path.to_owned(), id: None, file: None, looked: Instant::now(), is_whole: true, is_told: false }
    }

    fn reopen(&mut self) -> io::Result<()> {
        let file = open(&self.path)?;
        self.id = id(&file)?;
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

/// Opens `path` for appending, and creates it with mode 0640. Parent links owned by another user
/// are refused when running as root; the last name is not followed when it is a link, unless it is
/// one of [`LINKED_NAMES`]. What opens must be a regular file, a character device or a pipe.
fn open(path: &Path) -> io::Result<File> {
    let linked = LINKED_NAMES.iter().any(|name| path == Path::new(name));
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
