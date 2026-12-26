//! Atomic file writes for the state directory.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::Error;

/// Monotonic tie-breaker so rapid calls in the same nanosecond never collide.
static NEXT_SEQ: AtomicU64 = AtomicU64::new(0);

/// Writes `bytes` to `path` so that readers see either the old file or the new one, never a
/// partial write.
///
/// The bytes go to a new temporary file in the same directory (created exclusively, with `mode`
/// from the start, so a private key is never readable by other users even for a moment), are
/// fsynced, and are renamed over `path`. The parent directory is created if it does not exist, and
/// when running as root symbolic links owned by another user are refused on the way.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), Error> {
    let storage = |what: String| move |e: io::Error| Error::Storage(what, e);
    let dir = path
        .parent()
        .ok_or_else(|| Error::Config(format!("{} has no parent directory", path.display())))?;
    uniproxy_rt::file::create_dir_all_no_follow(dir)
        .map_err(storage(format!("creating {}", dir.display())))?;
    uniproxy_rt::file::write_atomic_no_follow(path, bytes, mode, true)
        .map_err(storage(format!("writing {}", path.display())))
}

/// The link to the generation of a name's certificate that is in use: `<name>/current/cert.pem` is
/// a path that stays, for whoever else reads it.
const CURRENT: &str = "current";

/// The certificate chain and the key that a name's directory holds now, both of one generation.
/// Before any generation was committed, these are `cert.pem` and `key.pem` of the directory itself.
pub fn pair_paths(name_dir: &Path) -> (PathBuf, PathBuf) {
    let dir = match in_use(name_dir) {
        Some(generation) => name_dir.join(generation),
        None => name_dir.to_path_buf(),
    };
    (dir.join("cert.pem"), dir.join("key.pem"))
}

fn in_use(name_dir: &Path) -> Option<String> {
    let link = fs::read_link(name_dir.join(CURRENT)).ok()?;
    link.to_str().filter(|name| is_generation(name)).map(str::to_owned)
}

/// A generation directory name: what [`stage_pair`] makes (two or three dash-separated numbers),
/// and nothing else.
fn is_generation(name: &str) -> bool {
    let parts: Vec<&str> = name.split('-').collect();
    matches!(parts.len(), 2 | 3) && parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Writes a certificate chain and its key as a new generation in `name_dir`, without making it
/// current. Returns the generation's name.
pub(crate) fn stage_pair(name_dir: &Path, chain: &[u8], key: &[u8]) -> Result<String, Error> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let seq = NEXT_SEQ.fetch_add(1, Ordering::Relaxed);
    let generation = format!("{nanos}-{}-{seq}", std::process::id());
    let dir = name_dir.join(&generation);
    write_atomic(&dir.join("key.pem"), key, 0o600)?;
    write_atomic(&dir.join("cert.pem"), chain, 0o644)?;
    Ok(generation)
}

/// Makes generation `generation` of `name_dir` the current one: one rename, so a reader or a crash sees
/// the old pair or the new one, never a key with another certificate. The one before it stays, for
/// whoever is about to read it; the older ones are removed, best effort.
pub(crate) fn make_current(name_dir: &Path, generation: &str) -> Result<(), Error> {
    if !is_generation(generation) {
        return Err(Error::Config(format!("invalid generation name {generation:?}")));
    }
    let before = in_use(name_dir);
    uniproxy_rt::file::replace_symlink_no_follow(name_dir, CURRENT, generation)
        .map_err(|e| Error::Storage(format!("linking {}", name_dir.join(CURRENT).display()), e))?;
    if let Ok(entries) = fs::read_dir(name_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name != generation && Some(&*name) != before.as_deref() && is_generation(&name) {
                let _ = uniproxy_rt::file::remove_subdir_files_no_follow(
                    name_dir,
                    &name,
                    &["cert.pem", "key.pem"],
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("uniproxy-acme-storage-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn read(p: &(PathBuf, PathBuf)) -> (Vec<u8>, Vec<u8>) {
        (fs::read(&p.0).unwrap(), fs::read(&p.1).unwrap())
    }

    #[test]
    fn a_staged_pair_is_invisible_until_it_is_made_current() {
        let d = dir("staged");
        let generation = stage_pair(&d, b"chain-1", b"key-1").unwrap();
        make_current(&d, &generation).unwrap();
        assert_eq!(read(&pair_paths(&d)), (b"chain-1".to_vec(), b"key-1".to_vec()));

        // A crash after the new pair is written and before it is made current: the old pair stays.
        stage_pair(&d, b"chain-2", b"key-2").unwrap();
        assert_eq!(read(&pair_paths(&d)), (b"chain-1".to_vec(), b"key-1".to_vec()));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn making_a_pair_current_leaves_the_one_before_it() {
        let d = dir("older");
        let pairs: Vec<String> = (1..=3)
            .map(|n| {
                let pair = stage_pair(&d, format!("chain-{n}").as_bytes(), format!("key-{n}").as_bytes()).unwrap();
                make_current(&d, &pair).unwrap();
                pair
            })
            .collect();
        assert_eq!(pairs.iter().map(|p| d.join(p).is_dir()).collect::<Vec<_>>(), [false, true, true]);
        assert_eq!(read(&pair_paths(&d)), (b"chain-3".to_vec(), b"key-3".to_vec()));
        assert_eq!(fs::read(d.join("current/cert.pem")).unwrap(), b"chain-3");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn before_any_commit_the_files_of_the_name_are_the_pair() {
        let d = dir("legacy");
        fs::write(d.join("cert.pem"), b"old-chain").unwrap();
        fs::write(d.join("key.pem"), b"old-key").unwrap();
        assert_eq!(read(&pair_paths(&d)), (b"old-chain".to_vec(), b"old-key".to_vec()));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_pointer_to_anything_but_a_generation_is_ignored() {
        let d = dir("pointer");
        std::os::unix::fs::symlink("../elsewhere", d.join(CURRENT)).unwrap();
        assert_eq!(pair_paths(&d).0, d.join("cert.pem"));
        assert!(make_current(&d, "../elsewhere").is_err(), "non-generation target must be rejected");
        assert!(make_current(&d, "not-a-generation").is_err(), "non-numeric generation must be rejected");
        let _ = fs::remove_dir_all(&d);
    }
}

