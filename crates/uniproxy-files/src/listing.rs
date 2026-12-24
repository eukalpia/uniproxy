//! The directory listing: a plain HTML page with a table, directories first.

use std::fmt::Write as _;

use uniproxy_time::http_date;

/// One entry of a directory. Hidden names are left out by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: Vec<u8>,
    pub dir: bool,
    pub len: u64,
    pub modified: i64,
}

/// A complete HTML page. `path` is the canonical request path of the directory, which ends
/// with '/'. `entries` are sorted in place: directories first, then by name.
// The signature is the caller's contract: it hands over the Vec it built, and gets it back sorted.
#[allow(clippy::ptr_arg)]
pub fn listing(path: &[u8], entries: &mut Vec<Entry>) -> String {
    entries.sort_by(|a, b| b.dir.cmp(&a.dir).then_with(|| a.name.cmp(&b.name)));
    let shown = String::from_utf8_lossy(path);
    let mut out = String::with_capacity(512 + entries.len() * 128);
    out.push_str(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>Index of ",
    );
    push_escaped(&mut out, &shown);
    out.push_str(
        "</title>\n<style>\n\
         :root { color-scheme: light dark; }\n\
         body { font: 16px/1.4 system-ui, sans-serif; margin: 2rem; max-width: 60rem; }\n\
         table { border-collapse: collapse; width: 100%; }\n\
         th, td { padding: .25rem .75rem; text-align: left; border-bottom: 1px solid #8884; }\n\
         td.n { text-align: right; font-variant-numeric: tabular-nums; }\n\
         </style>\n</head>\n<body>\n<h1>Index of ",
    );
    push_escaped(&mut out, &shown);
    out.push_str(
        "</h1>\n<table>\n<tr><th>Name</th><th>Size</th><th>Modified</th></tr>\n",
    );
    if path != b"/" {
        out.push_str("<tr><td><a href=\"../\">../</a></td><td class=\"n\">-</td><td></td></tr>\n");
    }
    for entry in entries.iter() {
        out.push_str("<tr><td><a href=\"./");
        push_link(&mut out, &entry.name);
        if entry.dir {
            out.push('/');
        }
        out.push_str("\">");
        push_escaped(&mut out, &String::from_utf8_lossy(&entry.name));
        if entry.dir {
            out.push('/');
            out.push_str("</a></td><td class=\"n\">-</td>");
        } else {
            let _ = write!(out, "</a></td><td class=\"n\">{}</td>", entry.len);
        }
        let _ = writeln!(out, "<td>{}</td></tr>", http_date(entry.modified));
    }
    out.push_str("</table>\n</body>\n</html>\n");
    out
}

/// Text in an element: the five characters that matter, escaped.
fn push_escaped(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
}

/// A name in a link, after `./`. Only characters that are safe in a path segment stay. ':' stays
/// too, so that a name such as `javascript:x` is still a relative link: `./javascript:x`.
fn push_link(out: &mut String, name: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in name {
        if b.is_ascii_alphanumeric() || b"-._~:@!$()*+,;=".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 15)]));
        }
    }
}
