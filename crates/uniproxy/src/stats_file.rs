//! The counters across a restart (`stats_file` in the configuration; HAProxy's `stats-file`).
//!
//! The file is read while the services are built, before any request, and its values are the base
//! of the counters of this process. At a graceful stop the counters are written, after the last
//! words of the logs. A reload may write the old process's counters after the new one has read the
//! file: the new one then starts without them.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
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
fn read(path: &Path) -> std::io::Result<String> {
    let mut text = String::new();
    File::open(path)?.take(overview::STATS_FILE_MAX as u64 + 1).read_to_string(&mut text)?;
    Ok(text)
}

/// Writes the counters to the file: into a file of its own next to it, which then takes its place,
/// so that a stop in the middle leaves the old file whole. Does nothing without a file.
pub(crate) fn save() {
    let Some(keep) = KEEP.get() else { return };
    let text = overview::stats_file(&keep.overviews);
    let mut tmp = keep.path.as_os_str().to_owned();
    tmp.push(format!(".tmp{}", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let written = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| f.write_all(text.as_bytes()).and_then(|()| f.sync_all()))
        .and_then(|()| fs::rename(&tmp, &keep.path));
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        note!("warning: stats_file {}: cannot write: {e}", keep.path.display());
    }
}
