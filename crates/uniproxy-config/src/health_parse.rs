//! Parsers for the health-check options: status lists, hex and escaped strings, regexes.
//! Pure functions, no panics on any input.

/// Largest body or response window a check reads (bytes); also bounds the check's memory.
pub const CHECK_READ_LIMIT: usize = 16 * 1024;

/// `200`, `200-299`, `200-299, 301, 404`: inclusive ranges of HTTP status codes (100..=999).
pub fn parse_status_list(s: &str) -> Result<Vec<(u16, u16)>, String> {
    let mut out = Vec::new();
    for part in s.split(',') {
        let part = part.trim();
        let (lo, hi) = match part.split_once('-') {
            Some((a, b)) => (status_code(a.trim())?, status_code(b.trim())?),
            None => {
                let c = status_code(part)?;
                (c, c)
            }
        };
        if lo > hi {
            return Err(format!("range {part} goes backwards"));
        }
        out.push((lo, hi));
    }
    if out.is_empty() {
        return Err("empty status list".into());
    }
    Ok(out)
}

fn status_code(s: &str) -> Result<u16, String> {
    match s.parse::<u16>() {
        Ok(c) if (100..=999).contains(&c) => Ok(c),
        _ => Err(format!("bad status code {s:?}, expected 100..999")),
    }
}

/// Hex digits in pairs; spaces are ignored (`"00 ff 0A"`).
pub fn parse_hex(s: &str) -> Result<Vec<u8>, String> {
    let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !digits.len().is_multiple_of(2) {
        return Err("hex string has an odd number of digits".into());
    }
    digits
        .chunks(2)
        .map(|p| Ok(hex_val(p[0])? << 4 | hex_val(p[1])?))
        .collect()
}

fn hex_val(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("not a hex digit: {:?}", char::from(b))),
    }
}

/// HAProxy-style escapes for `send` strings: `\r`, `\n`, `\t`, `\\`, `\xHH`.
pub fn parse_escaped(s: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(s.len());
    let mut it = s.bytes();
    while let Some(b) = it.next() {
        if b != b'\\' {
            out.push(b);
            continue;
        }
        match it.next() {
            Some(b'r') => out.push(b'\r'),
            Some(b'n') => out.push(b'\n'),
            Some(b't') => out.push(b'\t'),
            Some(b'\\') => out.push(b'\\'),
            Some(b'x') => {
                let hi = it.next().ok_or("\\x needs two hex digits")?;
                let lo = it.next().ok_or("\\x needs two hex digits")?;
                out.push(hex_val(hi)? << 4 | hex_val(lo)?);
            }
            Some(other) => return Err(format!("unknown escape \\{}", char::from(other))),
            None => return Err("dangling backslash".into()),
        }
    }
    Ok(out)
}

/// Checks that a regular expression compiles (the check compiles it again at start).
pub fn validate_regex(pattern: &str) -> Result<(), String> {
    regex::Regex::new(pattern).map(|_| ()).map_err(|e| format!("bad regular expression: {e}"))
}
