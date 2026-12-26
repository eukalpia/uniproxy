//! `show info` and `show stat`, byte for byte as HAProxy writes them (`stats.c`, `stats-json.c`): lines of text and
//! CSV, and the typed and JSON forms with the type and the tags of each field.

use std::borrow::Cow;
use std::fmt::Write;

use crate::command::{Format, InfoOpts};
use crate::fields::{INFO, STAT, Type};
use crate::model::{Info, StatRow};

/// The names of the letters of a tag in the JSON form.
fn tag_names(tags: &str) -> [&'static str; 3] {
    let letter = |at: usize| tags.as_bytes().get(at).copied().unwrap_or(b'?');
    let origin = match letter(0) {
        b'M' => "Metric",
        b'S' => "Status",
        b'K' => "Key",
        b'C' => "Config",
        b'P' => "Product",
        _ => "Unknown",
    };
    let nature = match letter(1) {
        b'G' => "Gauge",
        b'L' => "Limit",
        b'm' => "Min",
        b'M' => "Max",
        b'R' => "Rate",
        b'C' => "Counter",
        b'D' => "Duration",
        b'A' => "Age",
        b'T' => "Time",
        b'N' => "Name",
        b'O' => "Output",
        b'a' => "Avg",
        _ => "Unknown",
    };
    let scope = match letter(2) {
        b'P' => "Process",
        b'S' => "Service",
        b's' => "System",
        b'C' => "Cluster",
        _ => "Unknown",
    };
    [origin, nature, scope]
}

/// JSON string body with the escapes a JSON parser needs.
fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => _ = write!(out, "\\u{:04x}", c as u32),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A value of the type that its field has. One that counts 32 bits begins again after them, as in HAProxy: who
/// reads the type reads no more.
fn typed(kind: Type, value: &str) -> (&'static str, String) {
    let number = match kind {
        Type::Str => None,
        Type::U32 => value.parse::<u64>().ok().map(|n| (n as u32).to_string()),
        Type::U64 => value.parse::<u64>().ok().map(|n| n.to_string()),
        Type::S32 => value.parse::<i32>().ok().map(|n| n.to_string()),
    };
    match number {
        Some(n) => (kind.name(), n),
        None => ("str", value.to_owned()),
    }
}

/// Where a line is a field, a text must not begin another one.
fn one_line(value: &str) -> Cow<'_, str> {
    if value.contains(['\n', '\r']) { value.replace(['\n', '\r'], " ").into() } else { value.into() }
}

/// `,"tags":{...},"value":{...}}`: the end of a field in the JSON form.
fn json_end(out: &mut String, tags: &str, kind: &str, value: &str) {
    let [origin, nature, scope] = tag_names(tags);
    let value = if kind == "str" { json_str(value) } else { value.to_owned() };
    let _ = write!(
        out,
        "\"tags\":{{\"origin\":\"{origin}\",\"nature\":\"{nature}\",\"scope\":\"{scope}\"}},\"value\":{{\"type\":\"{kind}\",\"value\":{value}}}}}"
    );
}

/// `show info`.
pub fn render_info(info: &Info, opts: &InfoOpts) -> String {
    let mut out = String::new();
    let mut is_first = true;
    for (pos, field) in INFO.iter().enumerate() {
        let Some(value) = info.get(field.name) else { continue };
        let float = field.float.filter(|_| opts.float).map(|tags| (tags, info.fraction(field.name).unwrap_or(value)));
        let ((kind, value), tags) = match float {
            Some((tags, value)) => (("flt", value.to_owned()), tags),
            None => (typed(field.kind, value), field.tags),
        };
        match opts.format {
            Format::Default => _ = write!(out, "{}: {}", field.name, one_line(&value)),
            Format::Typed => _ = write!(out, "{pos}.{}.1:{tags}V:{kind}:{}", field.name, one_line(&value)),
            Format::Json => {
                let _ = write!(out, "{}{{\"field\":{{\"pos\":{pos},\"name\":\"{}\"}},\"processNum\":1,", if is_first { "" } else { "," }, field.name);
                json_end(&mut out, tags, kind, &value);
                is_first = false;
                continue;
            }
        }
        if opts.desc {
            let _ = write!(out, ":\"{}\"", field.about);
        }
        out.push('\n');
    }
    if opts.format == Format::Json { format!("[{out}]\n") } else { out }
}

/// CSV cell: quoted when it holds a comma, a quote or a line break, with quotes doubled; and always of one line.
fn csv_cell(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        let line = s.replace('\r', "").replace('\n', " ").replace('"', "\"\"");
        format!("\"{}\"", line.trim_end_matches(' '))
    } else {
        s.trim_end_matches(' ').to_owned()
    }
}

/// Renders `show stat` rows.
pub fn render_stat(rows: &[StatRow], format: Format, desc: bool) -> String {
    let mut out = stat_begin(format);
    for (i, row) in rows.iter().enumerate() {
        put_row(&mut out, row, i == 0, format, desc);
    }
    out.push_str(stat_end(format));
    out
}

/// What comes before the rows of `show stat`. In CSV `-` ends the columns that every version has: HAProxy may have
/// others after it.
pub fn stat_begin(format: Format) -> String {
    match format {
        Format::Default => {
            let names: String = STAT.iter().flat_map(|f| [f.name, ","]).collect();
            format!("# {names}-,\n")
        }
        Format::Typed => String::new(),
        Format::Json => "[".into(),
    }
}

/// What comes after them.
pub fn stat_end(format: Format) -> &'static str {
    if format == Format::Json { "]\n" } else { "" }
}

/// One row of `show stat`.
pub fn stat_row(out: &mut String, row: &StatRow, first: bool, format: Format) {
    put_row(out, row, first, format, false);
}

fn put_row(out: &mut String, row: &StatRow, first: bool, format: Format, desc: bool) {
    if format == Format::Default {
        for f in STAT {
            out.push_str(&csv_cell(row.cell(f.name)));
            out.push(',');
        }
        out.push_str("-,\n");
        return;
    }
    let (iid, sid) = (row.iid(), row.sid());
    let mut is_first = true;
    if format == Format::Json {
        out.push_str(if first { "[" } else { ",[" });
    }
    for (pos, f) in STAT.iter().enumerate() {
        let Some(value) = row.get(f.name) else { continue };
        let (kind, value) = typed(f.kind, value);
        let tags = f.tags(row.kind);
        if format == Format::Json {
            // As `stats-json.c`: a list of objects (frontend, server, backend), each the list of its fields.
            let _ = write!(
                out,
                "{}{{\"objType\":\"{}\",\"proxyId\":{iid},\"id\":{sid},\"field\":{{\"pos\":{pos},\"name\":\"{}\"}},\"processNum\":1,",
                if is_first { "" } else { "," },
                row.kind.json_name(),
                f.name,
            );
            json_end(out, tags, kind, &value);
            is_first = false;
            continue;
        }
        let _ = write!(out, "{}.{iid}.{sid}.{pos}.{}.1:{tags}{}:{kind}:{}", row.kind.letter(), f.name, if f.is_kept { 'P' } else { 'V' }, one_line(&value));
        if desc {
            let _ = write!(out, ":\"{}\"", f.about);
        }
        out.push('\n');
    }
    if format == Format::Json {
        out.push(']');
    }
}
