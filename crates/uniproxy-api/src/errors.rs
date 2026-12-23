//! `show errors`: the last bad messages, dumped the way HAProxy dumps them: the offset of each
//! line, the bytes with control characters escaped, and the error's position.

use crate::command::ErrorSide;
use crate::model::ErrorReport;

/// Output of one `show errors`, at most. Each message is already bounded by the store.
const MAX_OUT: usize = 256 * 1024;
/// Escaped characters on one dump line, after the offset.
const WIDTH: usize = 72;

pub fn render_errors(reports: &[ErrorReport]) -> String {
    let mut out = String::new();
    for r in reports {
        if out.len() >= MAX_OUT {
            out.push_str("# more errors are not shown: the output is limited\n");
            break;
        }
        let side = match r.side {
            ErrorSide::Request => "request",
            ErrorSide::Response => "response",
        };
        out.push_str(&format!(">>> [{}] proxy {} : invalid {side}\n", r.when, r.proxy));
        let server = r.server.as_deref().map(|s| format!(", server {s}")).unwrap_or_default();
        out.push_str(&format!("      src {}{server}\n", r.client));
        out.push_str(&format!("      {side} length {} bytes, error at position {}: {}\n\n", r.length, r.position, r.reason));
        dump(&r.data, &mut out);
        out.push('\n');
    }
    out
}

/// Lines of `data`, each broken at a newline; a long line is continued with `+` on the next.
fn dump(data: &[u8], out: &mut String) {
    let mut line_start = 0;
    for line in data.split_inclusive(|&b| b == b'\n') {
        let mut chunk = String::new();
        let mut chunk_start = line_start;
        for (i, &byte) in line.iter().enumerate() {
            let token = escape(byte);
            if !chunk.is_empty() && chunk.len() + token.len() > WIDTH {
                emit(out, chunk_start, chunk_start == line_start, &chunk);
                chunk.clear();
            }
            if chunk.is_empty() {
                chunk_start = line_start + i;
            }
            chunk.push_str(&token);
        }
        if !chunk.is_empty() {
            emit(out, chunk_start, chunk_start == line_start, &chunk);
        }
        line_start += line.len();
    }
}

fn emit(out: &mut String, offset: usize, first: bool, chunk: &str) {
    // The first line has two spaces after the offset, a continuation a '+' and one space.
    let sep = if first { "  " } else { "+ " };
    out.push_str(&format!("{offset:05}{sep}{chunk}\n"));
}

fn escape(byte: u8) -> String {
    match byte {
        b'\t' => "\\t".into(),
        b'\n' => "\\n".into(),
        b'\r' => "\\r".into(),
        27 => "\\e".into(),
        b'\\' => "\\\\".into(),
        32..=126 => (byte as char).to_string(),
        _ => format!("\\x{byte:02x}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_lines_are_broken_and_marked_and_controls_are_escaped() {
        let mut out = String::new();
        dump(b"ab\tc\r\n", &mut out);
        assert_eq!(out, "00000  ab\\tc\\r\\n\n");
        let mut long = String::new();
        dump(&[b'x'; 100], &mut long);
        let lines: Vec<&str> = long.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("00000  "));
        assert!(lines[1].starts_with("00072+ "));
        assert!(lines.iter().all(|l| l.len() <= 79));
    }
}
