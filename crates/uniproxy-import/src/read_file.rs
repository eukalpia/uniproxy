//! Files that the configuration names (the configuration itself, a crt-list, a map) are read only if
//! they are regular files of a sane size: a FIFO or a device would block the import or fill memory.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

/// The most bytes of one file the importer reads.
pub const LIMIT: u64 = 16 * 1024 * 1024;

/// The text of the regular file `path`, at most `LIMIT` bytes.
pub fn text(path: &Path) -> io::Result<String> {
    if !std::fs::metadata(path)?.is_file() {
        return Err(io::Error::other("не обычный файл"));
    }
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("не обычный файл"));
    }
    let mut buf = String::new();
    file.take(LIMIT + 1).read_to_string(&mut buf)?;
    if buf.len() as u64 > LIMIT {
        return Err(io::Error::other(format!("длиннее {LIMIT} байт")));
    }
    Ok(buf)
}
