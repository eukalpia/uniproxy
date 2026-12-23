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

/// The bytes of the file. `optional`: one that is not there is empty.
pub(super) fn read(path: &Path, optional: bool) -> Result<Vec<u8>, String> {
    match std::fs::read(path) {
        Ok(b) => Ok(b),
        Err(e) if optional && e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("cannot read '{}': {e}", path.display())),
    }
}
