//! Reads a stats-file as untrusted input (`stats-file.c`: `parse_header_line`, `parse_stat_line`,
//! `apply_stats_file`). Every size, count and value is bounded; what is wrong is skipped, and the
//! reader says so in its warnings. A file that is not a stats-file at all is refused at once.

use std::collections::HashSet;

use super::{columns_of, valid_guid};
use crate::registry::Registry;

/// Largest file that is read. A file of a process with a million objects is far below it.
pub const MAX_FILE: usize = 16 << 20;
/// Longest line; a longer one is skipped, as a line of HAProxy's `LINESIZE` is cut.
const MAX_LINE: usize = 4096;
/// Most columns of a header that are looked at.
const MAX_COLUMNS: usize = 64;

/// The section that a line of values belongs to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    Unset,
    Frontend,
    Backend,
}

/// The column slots of a header, by position after the `guid`: `None` for a name that is unknown
/// or belongs to the other section.
type Columns = Vec<Option<usize>>;

/// Preloads the counters that `text` has into `registries`: each object of a registry that has the
/// `guid` of a line gets the values of that line as the base of its counters. Returns the warnings
/// for the operator; an object that is not there is not a warning, as in HAProxy.
pub fn preload(text: &str, registries: &[&Registry]) -> Vec<String> {
    let mut warnings = Vec::new();
    if text.len() > MAX_FILE {
        warnings.push(format!("stats-file: larger than {MAX_FILE} bytes, not read"));
        return warnings;
    }
    let mut section = Section::Unset;
    let mut cols: Columns = Vec::new();
    let mut valid_format = false;
    let mut loaded: HashSet<(bool, String)> = HashSet::new();
    for (n, raw) in text.lines().enumerate() {
        let n = n + 1;
        if raw.len() > MAX_LINE {
            warnings.push(format!("stats-file line {n}: longer than {MAX_LINE} bytes, ignored"));
            continue;
        }
        let line = raw.trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        if line.starts_with('#') {
            match parse_header(line) {
                Some((s, c)) => {
                    section = s;
                    cols = c;
                }
                None if !valid_format => {
                    warnings.push("stats-file: invalid format, not read".into());
                    return warnings;
                }
                None => {
                    warnings.push(format!("stats-file line {n}: invalid header, ignored"));
                    section = Section::Unset;
                }
            }
            valid_format = true;
        } else if section != Section::Unset {
            let key_ok = load_line(line, section == Section::Frontend, &cols, registries, &mut loaded, &mut warnings);
            if !key_ok {
                warnings.push(format!("stats-file line {n}: invalid guid, ignored"));
            }
        } else if !valid_format {
            warnings.push("stats-file: invalid format, not read".into());
            return warnings;
        }
    }
    warnings
}

/// `#fe guid,<names>,` or `#be guid,<names>,`. A header of another section is `Unset`: its lines
/// are skipped. `None` is a broken header.
fn parse_header(line: &str) -> Option<(Section, Columns)> {
    if !line.ends_with(',') {
        return None;
    }
    let (word, rest) = line.split_once(' ')?;
    if word.len() < 2 {
        return None;
    }
    let section = match word {
        "#fe" => Section::Frontend,
        "#be" => Section::Backend,
        _ => return Some((Section::Unset, Vec::new())),
    };
    let mut names = rest.trim_start().split(',');
    if names.next() != Some("guid") {
        return None;
    }
    let known = columns_of(section == Section::Frontend);
    let cols = names
        .filter(|name| !name.is_empty())
        .take(MAX_COLUMNS)
        .map(|name| known.iter().find(|(k, _)| *k == name).map(|&(_, slot)| slot))
        .collect();
    Some((section, cols))
}

/// One line of values. Returns false if its `guid` is not valid; a value that is not a number is
/// skipped with a warning, and an object that comes twice keeps its first line.
fn load_line(line: &str, frontend: bool, cols: &Columns, registries: &[&Registry], loaded: &mut HashSet<(bool, String)>, warnings: &mut Vec<String>) -> bool {
    let mut parts = line.split(',');
    let guid = parts.next().unwrap_or_default();
    if !valid_guid(guid) {
        return false;
    }
    let mut values = Vec::new();
    for (i, part) in parts.enumerate().take(cols.len()) {
        let Some(slot) = cols[i] else { continue };
        if part.is_empty() {
            continue;
        }
        match part.bytes().all(|b| b.is_ascii_digit()).then(|| part.parse::<u64>().ok()).flatten() {
            Some(v) => values.push((slot, v)),
            None => warnings.push(format!("stats-file: value {part:?} of {guid} is not a number, skipped")),
        }
    }
    if !loaded.insert((frontend, guid.to_string())) {
        warnings.push(format!("stats-file: {guid} again, its first line is kept"));
        return true;
    }
    // A guid that no registry has is not an error: the object may be gone since the file was written.
    registries.iter().any(|r| r.preload_guid(frontend, guid, &values));
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{FrontendId, RegistryBuilder};
    use crate::snapshot::HTTP_CLASSES;

    fn registry() -> Registry {
        let mut b = RegistryBuilder::new();
        let site = b.frontend("site");
        b.frontend_guid(site, "site-guid");
        let pool = b.backend("pool");
        b.backend_guid(pool, "pool-guid");
        let reg = b.build(2).unwrap();
        reg.add_server_with_guid(pool, "s1", false, Default::default(), Some("srv-guid")).unwrap();
        reg
    }

    fn registry_with_site() -> (Registry, FrontendId) {
        let mut b = RegistryBuilder::new();
        let site = b.frontend("site");
        b.frontend_guid(site, "site-guid");
        (b.build(1).unwrap(), site)
    }

    fn file(fe: &str, be: &str) -> String {
        format!("#fe guid,stot,bin,bout,dreq,ereq,req_tot,hrsp_1xx,hrsp_2xx,hrsp_3xx,hrsp_4xx,hrsp_5xx,hrsp_other,\n{fe}\n#be guid,stot,bin,bout,econ,eresp,wretr,req_tot,hrsp_1xx,hrsp_2xx,hrsp_3xx,hrsp_4xx,hrsp_5xx,hrsp_other,cli_abrt,srv_abrt,\n{be}\n")
    }

    #[test]
    fn a_dump_reads_back_as_the_same_counters() {
        let (a, site) = registry_with_site();
        let t = a.thread(0).unwrap();
        for _ in 0..5 {
            t.frontend(site).request(0);
        }
        let dump = a.stats_file();
        assert!(dump.starts_with("#fe guid,stot,"), "{dump}");
        assert!(dump.contains("\n#be guid,"));
        let (b, _) = registry_with_site();
        assert!(preload(&dump, &[&b]).is_empty());
        assert_eq!(b.snapshot(0).frontends[0].requests_total, 5);
    }

    #[test]
    fn the_values_are_the_base_and_clearing_drops_them() {
        let reg = registry();
        let text = file("site-guid,1,2,3,4,5,6,7,8,9,10,11,12,\n", "pool-guid,20,0,0,0,0,0,0,0,0,0,0,0,0,0,0\nsrv-guid,30,0,0,0,0,0,0,0,0,0,0,0,0,0,0\n");
        assert!(preload(&text, &[&reg]).is_empty());
        let now = reg.snapshot(0);
        assert_eq!((now.frontends[0].connections_total, now.frontends[0].bytes_in, now.frontends[0].denied), (1, 2, 4));
        assert_eq!(now.frontends[0].responses[HTTP_CLASSES - 1], 12);
        assert_eq!((now.backends[0].traffic.sessions_total, now.servers[0].traffic.sessions_total), (20, 30));
        reg.clear_all();
        let now = reg.snapshot(0);
        assert_eq!((now.frontends[0].connections_total, now.backends[0].traffic.sessions_total), (0, 0));
    }

    #[test]
    fn what_is_wrong_is_skipped_and_said() {
        let reg = registry();
        let text = file("site-guid,1,x,3,-4,,6,7,8,9,10,11,12,\nno-such,9,\nbad guid,1\nsite-guid,1,1,1,1,1,1,1,1,1,1,1,1,\n", "srv-guid,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15\n");
        let warnings = preload(&text, &[&reg]);
        assert!(warnings.iter().any(|w| w.contains("\"x\"")), "{warnings:?}");
        assert!(warnings.iter().any(|w| w.contains("invalid guid")), "{warnings:?}");
        assert!(warnings.iter().any(|w| w.contains("again")), "{warnings:?}");
        let now = reg.snapshot(0);
        assert_eq!(now.frontends[0].connections_total, 1, "the first line of the object is kept, the value of 'x' is not");
        assert_eq!(now.frontends[0].denied, 0, "a value that is not a number is not loaded");
        assert_eq!(now.frontends[0].requests_total, 6);
    }

    #[test]
    fn a_file_that_is_not_one_is_refused_at_once() {
        let reg = registry();
        assert_eq!(preload("hello\n#fe guid,stot,\nsite-guid,5,\n", &[&reg]).len(), 1);
        assert_eq!(reg.snapshot(0).frontends[0].connections_total, 0);
        let huge = "x".repeat(MAX_FILE + 1);
        assert!(preload(&huge, &[&reg])[0].contains("larger"));
    }

    #[test]
    fn long_lines_and_many_columns_are_bounded() {
        let reg = registry();
        let long = format!("#fe guid,stot,\nsite-guid,{}\n", "1".repeat(MAX_LINE));
        assert!(preload(&long, &[&reg])[0].contains("longer"));
        let names: String = (0..200).map(|i| format!("c{i},")).collect();
        let wide = format!("#fe guid,stot,{names}\nsite-guid,7,\n");
        assert!(preload(&wide, &[&reg]).is_empty());
        assert_eq!(reg.snapshot(0).frontends[0].connections_total, 7);
    }
}
