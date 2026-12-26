//! Reading lists from files (7.1 `-f`, 7.3.1 `map`).

use std::path::Path;

/// Whether the lines of a file have a key only, or a key and a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Columns {
    Key,
    KeyAndValue,
}

fn blank(c: &u8) -> bool {
    matches!(c, b' ' | b'\t')
}

fn trim_end(s: &[u8]) -> &[u8] {
    let end = s.iter().rposition(|c| !blank(c)).map_or(0, |i| i + 1);
    &s[..end]
}

/// The entries of a file with the numbers of their lines. A line that starts with `#` is a
/// comment; blanks around an entry do not count.
pub(super) fn entries(text: &[u8], columns: Columns) -> impl Iterator<Item = (usize, &[u8], &[u8])> {
    text.split(|&c| c == b'\n').enumerate().filter_map(move |(i, line)| {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.starts_with(b"#") {
            return None;
        }
        let line = trim_end(&line[line.iter().position(|c| !blank(c))?..]);
        let (key, value) = match (columns, line.iter().position(blank)) {
            (Columns::KeyAndValue, Some(end)) => {
                let value = &line[end..];
                (&line[..end], &value[value.iter().position(|c| !blank(c)).unwrap_or(0)..])
            }
            _ => (line, &[][..]),
        };
        Some((i + 1, key, value))
    })
}

/// Maximum size of a list or map file read from disk (1 GiB): large enough for full GeoIP
/// and blocklist maps while stopping endless devices if one slips past the regular-file check.
const MAX_LIST_FILE: u64 = 1024 * 1024 * 1024;

/// The bytes of the regular file. `optional`: one that is not there is empty.
pub(super) fn read(path: &Path, optional: bool) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    let shown = path.display();
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if optional && e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("cannot read '{shown}': {e}")),
    };
    if !meta.is_file() {
        return Err(format!("'{shown}' is not a regular file"));
    }
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if optional && e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("cannot read '{shown}': {e}")),
    };
    if !file.metadata().map_err(|e| format!("cannot read '{shown}': {e}"))?.is_file() {
        return Err(format!("'{shown}' is not a regular file"));
    }
    let mut out = Vec::new();
    file.take(MAX_LIST_FILE + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("cannot read '{shown}': {e}"))?;
    if out.len() as u64 > MAX_LIST_FILE {
        return Err(format!("'{shown}' is larger than {MAX_LIST_FILE} bytes"));
    }
    Ok(out)
}
