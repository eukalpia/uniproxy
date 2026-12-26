//! What an order writes into the DNS is written down on the disk first, and struck out when it has been removed
//! again. What an order has left behind, because it broke off, because the API did not answer at the end, or
//! because the process died, is found here by whoever comes next, and removed: that and nothing else.
//!
//! A file per record in `<state_dir>/_dns_records`. While its order runs the file is locked, which ends with the
//! process however it dies. So the worker that begins during a reload does not take away the records of the one
//! that is about to go.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use ring::digest::{SHA256, digest};
use serde_json::{Value, json};
use uniproxy_rt::file;

use crate::dns_net::{Record, parse};
use crate::error::Error;
use crate::provider::Provider;

/// No section of `acme` and no certificate has a name that begins like this.
const DIR: &str = "_dns_records";
const MOST_BYTES: u64 = 4096;
/// Files that are looked at in one go.
const MOST_AT_ONCE: usize = 1000;
/// What nobody can remove for so long, because its provider is gone from the configuration, is forgotten.
const FORGET: Duration = Duration::from_secs(30 * 24 * 3600);
/// For all that is left of one order or one process.
const PATIENCE: Duration = Duration::from_secs(120);

/// A record that is written down, and belongs to an order that runs.
pub(crate) struct Noted {
    pub record: Record,
    path: PathBuf,
    /// Locked, until this is dropped.
    _file: File,
}

/// Notes that `provider` is about to add `record`.
pub(crate) fn note(state_dir: &Path, provider: &str, record: Record) -> Result<Noted, Error> {
    let dir = state_dir.join(DIR);
    let id: String = digest(&SHA256, format!("{provider}\0{}\0{}", record.name, record.value).as_bytes()).as_ref()[..16].iter().map(|b| format!("{b:02x}")).collect();
    let path = dir.join(format!("{id}.json"));
    let failed = |e| Error::Storage(format!("writing {}", path.display()), e);
    let text = json!({ "provider": provider, "name": record.name, "value": record.value }).to_string();
    // It gets its name when it is whole and locked: until then nobody takes it for left behind.
    let ready = dir.join(format!(".{id}.{}.new", std::process::id()));
    file::create_dir_all_no_follow(&dir).map_err(failed)?;
    file::write_atomic_no_follow(&ready, text.as_bytes(), 0o600, true).map_err(failed)?;
    let named = file::open_regular_read(&ready).and_then(|f| {
        f.try_lock().map_err(std::io::Error::from)?;
        std::fs::rename(&ready, &path)?;
        Ok(f)
    });
    match named {
        Ok(file) => Ok(Noted { record, path, _file: file }),
        Err(e) => {
            let _ = std::fs::remove_file(&ready);
            Err(failed(e))
        }
    }
}

/// Removes the records of an order that is over. What cannot be removed now stays written down.
pub(crate) async fn remove(provider: &Provider, noted: Vec<Noted>) {
    let limit = Instant::now() + PATIENCE;
    for n in noted {
        match provider.remove(&n.record, limit).await {
            Ok(()) => drop(std::fs::remove_file(&n.path)),
            Err(e) => uniproxy_rt::note!("acme: the TXT record {} is not removed yet, that will be tried again: {e}", n.record.name),
        }
    }
}

/// Reads a file of [`note`]: the label of its provider, and the record.
fn read(text: &[u8]) -> Option<(String, Record)> {
    let v: Value = serde_json::from_slice(text).ok()?;
    let field = |k: &str| v.get(k)?.as_str().map(str::to_owned);
    let record = Record { name: field("name")?, value: field("value")? };
    // Nothing but what an order writes: the name and the digest go into a request.
    let is_digest = record.value.len() == 43 && record.value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    (is_digest && parse(&record.name).is_ok()).then_some((field("provider")?, record))
}

/// Removes what orders of `state_dir` have left behind that do not run any more, each record by the one of
/// `providers` that has added it. Returns how many are still there.
pub async fn sweep(state_dir: &Path, providers: &[&Provider]) -> usize {
    let dir = state_dir.join(DIR);
    let Ok(entries) = std::fs::read_dir(&dir) else { return 0 };
    let limit = Instant::now() + PATIENCE;
    let mut left = 0;
    for entry in entries.flatten().take(MOST_AT_ONCE) {
        let path = entry.path();
        let name = entry.file_name();
        if name.as_encoded_bytes().starts_with(b".") {
            // The process has died before the file got its name, and so before the record was added.
            if age(&path).is_some_and(|a| a > PATIENCE) {
                let _ = std::fs::remove_file(&path);
            }
            continue;
        }
        let Ok(file) = file::open_regular_read(&path) else { continue };
        if file.try_lock().is_err() {
            continue; // its order runs
        }
        let Some((label, record)) = file::read_whole(&path, MOST_BYTES).ok().and_then(|t| read(&t)) else {
            uniproxy_rt::note!("warning: acme: {} is no note of a DNS record; it is left alone", path.display());
            continue;
        };
        let removed = match providers.iter().find(|p| p.label() == label) {
            Some(provider) => provider.remove(&record, limit).await.map_err(|e| e.to_string()),
            None => Err("its provider is not in the configuration any more".to_owned()),
        };
        match removed {
            Ok(()) => {
                uniproxy_rt::note!("acme: the TXT record {} that an earlier order has left is removed", record.name);
                let _ = std::fs::remove_file(&path);
            }
            Err(e) => {
                left += 1;
                uniproxy_rt::note!("warning: acme: the TXT record {} with the value {} that an earlier order has left is still there: {e}", record.name, record.value);
                if age(&path).is_some_and(|a| a > FORGET) {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
    }
    left
}

fn age(path: &Path) -> Option<Duration> {
    SystemTime::now().duration_since(std::fs::symlink_metadata(path).ok()?.modified().ok()?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_an_order_writes_is_read_back() {
        let value = "x".repeat(43);
        let text = |name: &str, value: &str| json!({ "provider": "p", "name": name, "value": value }).to_string();
        assert!(read(text("_acme-challenge.a.test", &value).as_bytes()).is_some());
        for (name, value) in [("_acme-challenge.a.test", "short"), ("a b", value.as_str()), ("a?b=c", &value), ("a.test", &"\"".repeat(43)), ("", "")] {
            assert!(read(text(name, value).as_bytes()).is_none(), "{name} {value}");
        }
        assert!(read(b"{}").is_none() && read(b"").is_none());
    }
}
