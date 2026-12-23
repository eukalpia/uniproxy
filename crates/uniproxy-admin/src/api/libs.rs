//! `show libs`: the packages this binary is built from, read from the lock file that the build
//! used (compiled in, so the list is the one of this build).

/// The lock file of the workspace.
const LOCK: &str = include_str!("../../../../Cargo.lock");

/// `(name, version)` of every package in the lock file, in its order.
pub(super) fn packages() -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut name: Option<&str> = None;
    for line in LOCK.lines() {
        if line == "[[package]]" {
            name = None;
        } else if let Some(v) = quoted(line, "name = ") {
            name = Some(v);
        } else if let (Some(n), Some(v)) = (name, quoted(line, "version = ")) {
            out.push((n.to_string(), v.to_string()));
            name = None;
        }
    }
    out
}

/// The text between the quotes after `key`, when the line starts with `key`.
fn quoted<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.strip_prefix(key)?.strip_prefix('"')?.strip_suffix('"')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_package_has_a_version_and_this_crate_is_listed() {
        let all = packages();
        assert!(all.len() > 10, "{all:?}");
        assert!(all.iter().any(|(n, _)| n == "uniproxy-admin"), "{all:?}");
        assert!(all.iter().all(|(n, v)| !n.is_empty() && !v.is_empty()));
    }
}
