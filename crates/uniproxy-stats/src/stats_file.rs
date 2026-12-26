//! HAProxy's stats-file (`stats-file.c`): the cumulative counters of frontends, backends and
//! servers, each line under its `guid`.
//!
//! A file has a header line for each section: `#fe guid,<names>,` for the frontends and
//! `#be guid,<names>,` for the backends and their servers. Each following line starts with the
//! `guid` of an object and has one value per column of the header. The names are HAProxy's, so a
//! file is read by either program; a column that one of them does not have is skipped.
//!
//! [`Registry::stats_file`] writes it, and [`preload`] reads it at start as the values that the
//! counters begin with. Only objects that have a `guid` are written, as in HAProxy.

mod read;

use crate::layout::{be, fe};
use crate::registry::Registry;
use crate::snapshot::HTTP_CLASSES;

pub use read::{MAX_FILE, preload};

/// Longest `guid`, as HAProxy's `GUID_MAX_LEN` (its guid.c).
const GUID_MAX_LEN: usize = 127;

/// HAProxy's names of the six response classes, in the order of `Traffic::responses`.
const RESPONSE_NAMES: [&str; HTTP_CLASSES] = ["hrsp_1xx", "hrsp_2xx", "hrsp_3xx", "hrsp_4xx", "hrsp_5xx", "hrsp_other"];

/// The columns of a frontend section: each name with the slot of the counter it stores.
fn frontend_columns() -> Vec<(&'static str, usize)> {
    let mut cols = vec![
        ("stot", fe::CONNECTIONS_TOTAL),
        ("bin", fe::BYTES_IN),
        ("bout", fe::BYTES_OUT),
        ("dreq", fe::DENIED),
        ("ereq", fe::ERRORS),
        ("req_tot", fe::REQUESTS_TOTAL),
    ];
    cols.extend(RESPONSE_NAMES.iter().enumerate().map(|(i, name)| (*name, fe::RESPONSES + i)));
    cols
}

/// The columns of a backend section, which holds its servers too.
fn backend_columns() -> Vec<(&'static str, usize)> {
    let mut cols = vec![
        ("stot", be::SESSIONS_TOTAL),
        ("bin", be::BYTES_IN),
        ("bout", be::BYTES_OUT),
        ("econ", be::CONNECT_ERRORS),
        ("eresp", be::RESPONSE_ERRORS),
        ("wretr", be::RETRIES),
        ("req_tot", be::REQUESTS_TOTAL),
    ];
    cols.extend(RESPONSE_NAMES.iter().enumerate().map(|(i, name)| (*name, be::RESPONSES + i)));
    cols.extend([("cli_abrt", be::CLIENT_ABORTS), ("srv_abrt", be::SERVER_ABORTS)]);
    cols
}

/// The syntax of a `guid` (guid.c): 1 to 127 characters, letters, digits, `.`, `:`, `_` and `-`.
pub(crate) fn valid_guid(guid: &str) -> bool {
    (1..=GUID_MAX_LEN).contains(&guid.len()) && guid.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'_' | b'-'))
}

impl Registry {
    /// The counters of every frontend, backend and server that has a `guid`, as the stats-file of
    /// HAProxy writes them: a frontend section, a blank line, then the backend section.
    /// Counts since the last `clear counters all`, plus what was preloaded.
    pub fn stats_file(&self) -> String {
        let mut out = String::new();
        let fe = frontend_columns();
        header(&mut out, "#fe", &fe);
        for (i, guid) in self.frontend_guids.iter().enumerate() {
            let Some(guid) = guid.as_deref().filter(|g| valid_guid(g)) else { continue };
            let base = self.layout().frontend_base(i);
            line(&mut out, guid, fe.iter().map(|&(_, slot)| self.block.since_cleared(base + slot)));
        }
        out.push('\n');
        let backend = backend_columns();
        header(&mut out, "#be", &backend);
        for (i, guid) in self.backend_guids.iter().enumerate() {
            let Some(guid) = guid.as_deref().filter(|g| valid_guid(g)) else { continue };
            let base = self.layout().backend_base(i);
            line(&mut out, guid, backend.iter().map(|&(_, slot)| self.block.since_cleared(base + slot)));
        }
        for tally in self.servers().iter().flatten() {
            let Some(guid) = tally.guid().filter(|g| valid_guid(g)) else { continue };
            line(&mut out, guid, backend.iter().map(|&(_, slot)| tally.block.since_cleared(slot)));
        }
        out
    }

    /// Adds `values` (column slot, value) to the counters of the frontend, backend or server with
    /// `guid`, in the section `frontend` or not. Returns false if this registry has no such object.
    /// Only before traffic: the values are the base of the counters.
    pub(crate) fn preload_guid(&self, frontend: bool, guid: &str, values: &[(usize, u64)]) -> bool {
        let layout = self.layout();
        if frontend {
            let Some(i) = self.frontend_guids.iter().position(|g| g.as_deref() == Some(guid)) else { return false };
            values.iter().for_each(|&(slot, v)| self.block.preload(layout.frontend_base(i) + slot, v));
            return true;
        }
        if let Some(i) = self.backend_guids.iter().position(|g| g.as_deref() == Some(guid)) {
            values.iter().for_each(|&(slot, v)| self.block.preload(layout.backend_base(i) + slot, v));
            return true;
        }
        let servers = self.servers();
        let Some(tally) = servers.iter().flatten().find(|t| t.guid() == Some(guid)) else { return false };
        values.iter().for_each(|&(slot, v)| tally.block.preload(slot, v));
        true
    }
}

/// The column slots of a section, for the reader: the names that section has.
pub(crate) fn columns_of(frontend: bool) -> Vec<(&'static str, usize)> {
    if frontend { frontend_columns() } else { backend_columns() }
}

fn header(out: &mut String, section: &str, cols: &[(&str, usize)]) {
    out.push_str(section);
    out.push_str(" guid,");
    for (name, _) in cols {
        out.push_str(name);
        out.push(',');
    }
    out.push('\n');
}

fn line(out: &mut String, guid: &str, values: impl Iterator<Item = u64>) {
    out.push_str(guid);
    out.push(',');
    for v in values {
        out.push_str(&v.to_string());
        out.push(',');
    }
    out.push('\n');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guids_follow_haproxy() {
        assert!(valid_guid("site-1.a:b_c"));
        assert!(!valid_guid(""));
        assert!(!valid_guid("a b"));
        assert!(!valid_guid("a,b"));
        assert!(valid_guid(&"x".repeat(127)));
        assert!(!valid_guid(&"x".repeat(128)));
    }

    #[test]
    fn columns_are_inside_their_objects() {
        assert!(frontend_columns().iter().all(|&(_, s)| s < fe::SLOTS));
        assert!(backend_columns().iter().all(|&(_, s)| s < be::SLOTS));
    }
}
