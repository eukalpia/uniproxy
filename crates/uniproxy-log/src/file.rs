//! The access log file. Root opens it before it drops its rights, so the open leads only to the file
//! that the operator named.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// How often it is looked whether the name is of another file now.
const LOOK: Duration = Duration::from_secs(1);

/// The file with a name, whichever that is: when `logrotate` has moved it away, the log goes on in a
/// new one, and nobody has to say so.
pub(crate) struct LogFile {
    path: PathBuf,
    file: File,
    /// Device and number of a regular file. The others stay what they are.
    id: Option<(u64, u64)>,
    looked: Instant,
    /// What was written last ends a line: a line is not divided between two files.
    is_whole: bool,
}

impl LogFile {
    pub(crate) fn open(path: &Path) -> io::Result<LogFile> {
        let file = open(path)?;
        Ok(LogFile { path: path.to_owned(), id: id(&file)?, file, looked: Instant::now(), is_whole: true })
    }

    fn follow(&mut self) {
        if self.id.is_none() || !self.is_whole || self.looked.elapsed() < LOOK {
            return;
        }
        self.looked = Instant::now();
        let there = std::fs::symlink_metadata(&self.path).ok().map(|m| (m.dev(), m.ino()));
        // Without the right to open a new one the old one is better than nothing.
        if there != self.id
            && let Ok(file) = open(&self.path)
            && let Ok(id) = id(&file)
        {
            (self.file, self.id) = (file, id);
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
        let n = self.file.write(bytes)?;
        self.is_whole = bytes[..n].last().map_or(self.is_whole, |b| *b == b'\n');
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// Names that the system links elsewhere, and that operators name on purpose: in a container
/// `/dev/stdout` is a link to the descriptor of the process. Nobody but root can put them there.
const LINKED_NAMES: [&str; 3] = ["/dev/stdout", "/dev/stderr", "/dev/null"];

/// Opens `path` for appending, and creates it with mode 0640. The last name is not followed when
/// it is a link, unless it is one of [`LINKED_NAMES`]. What opens must be a regular file, a
/// character device or a pipe.
fn open(path: &Path) -> io::Result<File> {
    let linked = LINKED_NAMES.iter().any(|name| path == Path::new(name));
    let no_follow = if linked { 0 } else { libc::O_NOFOLLOW };
    // O_NONBLOCK: a FIFO that nobody reads fails at once, and does not hold the start.
    let flags = libc::O_NONBLOCK | libc::O_NOCTTY | no_follow;
    let file = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o640)
        .custom_flags(flags)
        .open(path)
        .map_err(|e| match e.raw_os_error() {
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
