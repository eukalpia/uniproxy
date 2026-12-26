//! Output rendering. Byte layout follows HAProxy where tools parse it: the `show stat` CSV
//! header and rows, `show info` "Name: value" lines, `show servers state` version 1, and the
//! `typed` and `json` shapes of management.txt 9.2 and `stats-json.c`.
//!
//! Typed and JSON tags (origin, nature, scope) are only filled in for the `show info` fields in
//! the management.txt 9.2 examples. Other fields carry the placeholder tag `----`, which
//! JSON reports as `Unknown`. Consumers must not treat those tags as authoritative.

use crate::command::Format;
use crate::model::{Activity, Info, Resolver, STAT_FIELDS, ServerState, StatRow};

/// Tags for the fields shown with tags in management.txt 9.2.
fn info_tags(name: &str) -> &'static str {
    match name {
        "Name" | "Version" | "Release_date" => "POSV",
        "Nbthread" | "Nbproc" => "CGSV",
        "Process_num" => "KGPV",
        "Pid" => "SGPV",
        "Uptime" | "Uptime_sec" => "MDPV",
        "Memmax_MB" => "CLPV",
        "PoolAlloc_MB" | "PoolUsed_MB" => "MGPV",
        "PoolFailed" => "MCPV",
        _ => "----",
    }
}

/// Typed `str` for the fields that hold text; everything else is numeric when it parses.
fn info_type(name: &str, value: &str) -> &'static str {
    const TEXT: &[&str] = &[
        "Name",
        "Version",
        "Release_date",
        "Uptime",
        "node",
        "description",
        "Build info",
    ];
    if TEXT.contains(&name) || value.parse::<u64>().is_err() {
        "str"
    } else {
        "u32"
    }
}

fn origin_name(c: char) -> &'static str {
    match c {
        'M' => "Metric",
        'S' => "Status",
        'K' => "Key",
        'C' => "Config",
        'P' => "Product",
        _ => "Unknown",
    }
}

fn nature_name(c: char) -> &'static str {
    match c {
        'A' => "Age",
        'a' => "Average",
        'C' => "Counter",
        'D' => "Duration",
        'G' => "Gauge",
        'L' => "Limit",
        'M' => "Maximum",
        'm' => "Minimum",
        'N' => "Name",
        'O' => "Output",
        'R' => "Rate",
        'T' => "Time",
        _ => "Unknown",
    }
}

fn scope_name(c: char) -> &'static str {
    match c {
        'C' => "Cluster",
        'P' => "Process",
        'S' => "Service",
        's' => "System",
        _ => "Unknown",
    }
}

/// `(origin, nature, scope)` names for a 4-character tag such as `POSV`.
fn tag_names(tags: &str) -> (&'static str, &'static str, &'static str) {
    let mut chars = tags.chars();
    let o = chars.next().map_or("Unknown", origin_name);
    let n = chars.next().map_or("Unknown", nature_name);
    let s = chars.next().map_or("Unknown", scope_name);
    (o, n, s)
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
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_tags(tags: &str) -> String {
    let (o, n, s) = tag_names(tags);
    format!("{{\"origin\":\"{o}\",\"nature\":\"{n}\",\"scope\":\"{s}\"}}")
}

/// Renders `show info` in the requested format.
pub fn render_info(info: &Info, format: Format) -> String {
    match format {
        Format::Default => {
            let mut out = String::new();
            for (_, name, value) in info.ordered() {
                out.push_str(&format!("{name}: {value}\n"));
            }
            out
        }
        Format::Typed => {
            let mut out = String::new();
            for (pos, name, value) in info.ordered() {
                out.push_str(&format!(
                    "{pos}.{name}.1:{}:{}:{value}\n",
                    info_tags(name),
                    info_type(name, value)
                ));
            }
            out
        }
        Format::Json => {
            let items: Vec<String> = info
                .ordered()
                .map(|(pos, name, value)| {
                    let ty = info_type(name, value);
                    let v = if ty == "u32" { value.to_string() } else { json_str(value) };
                    format!(
                        "{{\"field\":{{\"pos\":{pos},\"name\":{}}},\"processNum\":1,\"tags\":{},\"value\":{{\"type\":\"{ty}\",\"value\":{v}}}}}",
                        json_str(name),
                        json_tags(info_tags(name)),
                    )
                })
                .collect();
            format!("[{}]\n", items.join(","))
        }
    }
}

/// CSV cell: quoted when it holds a comma, a quote or a line break, with quotes doubled.
fn csv_cell(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// The `# pxname,svname,...,` header line of `show stat`.
pub fn stat_csv_header() -> String {
    let mut out = String::from("# ");
    for f in STAT_FIELDS {
        out.push_str(f);
        out.push(',');
    }
    out.push('\n');
    out
}

/// Renders `show stat` rows.
pub fn render_stat(rows: &[StatRow], format: Format) -> String {
    let mut out = stat_begin(format);
    for (i, row) in rows.iter().enumerate() {
        stat_row(&mut out, row, i == 0, format);
    }
    out.push_str(stat_end(format));
    out
}

/// What comes before the rows of `show stat`.
pub fn stat_begin(format: Format) -> String {
    match format {
        Format::Default => stat_csv_header(),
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
    match format {
        Format::Default => {
            for f in STAT_FIELDS {
                out.push_str(&csv_cell(row.cell(f)));
                out.push(',');
            }
            out.push('\n');
        }
        Format::Typed => {
            for (pos, name) in STAT_FIELDS.iter().enumerate() {
                let Some(value) = row.get(name) else { continue };
                // (A line is a field: a name must not begin another one.)
                let value = &value.replace(['\n', '\r'], " ");
                out.push_str(&format!(
                    "{}.{}.{}.{pos}.1:----:{}:{value}\n",
                    row.kind.letter(),
                    row.iid(),
                    row.sid(),
                    stat_type(name, value),
                ));
            }
        }
        Format::Json => {
            // As `stats-json.c`: a list of objects (frontend, server, backend), each the list
            // of its fields.
            let mut items = Vec::new();
            for (pos, name) in STAT_FIELDS.iter().enumerate() {
                let Some(value) = row.get(name) else { continue };
                let ty = stat_type(name, value);
                let v = if ty == "u32" {
                    value.to_string()
                } else {
                    json_str(value)
                };
                items.push(format!(
                    "{{\"objType\":\"{}\",\"proxyId\":{},\"id\":{},\"field\":{{\"pos\":{pos},\"name\":{}}},\"processNum\":1,\"tags\":{},\"value\":{{\"type\":\"{ty}\",\"value\":{v}}}}}",
                    row.kind.json_name(),
                    row.iid(),
                    row.sid(),
                    json_str(name),
                    json_tags("----"),
                ));
            }
            if !first {
                out.push(',');
            }
            out.push_str(&format!("[{}]", items.join(",")));
        }
    }
}

/// Typed value kind for a stat column.
fn stat_type(name: &str, value: &str) -> &'static str {
    const TEXT: &[&str] = &[
        "pxname",
        "svname",
        "status",
        "check_status",
        "check_code",
        "check_desc",
        "agent_status",
        "agent_desc",
        "last_chk",
        "last_agt",
        "addr",
        "cookie",
        "mode",
        "algo",
        "proto",
        "hanafail",
        "agent_code",
        "tracked",
        "agg_server_status",
        "agg_server_status_check",
        "agg_check_status",
    ];
    if TEXT.contains(&name) || value.parse::<u64>().is_err() {
        "str"
    } else {
        "u32"
    }
}

/// The `show servers state` version 1 dump (`proxy.c`, `cli_io_handler_servers_state`).
pub fn render_servers_state(servers: &[ServerState]) -> String {
    let mut out = String::from(
        "1\n# be_id be_name srv_id srv_name srv_addr srv_op_state srv_admin_state srv_uweight srv_iweight srv_time_since_last_change srv_check_status srv_check_result srv_check_health srv_check_state srv_agent_state bk_f_forced_id srv_f_forced_id srv_fqdn srv_port srvrecord srv_use_ssl srv_check_port srv_check_addr srv_agent_addr srv_agent_port\n",
    );
    for s in servers {
        let dash = |v: &str| {
            if v.is_empty() {
                "-".to_string()
            } else {
                v.to_string()
            }
        };
        out.push_str(&format!(
            "{} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {}\n",
            s.be_id,
            s.be_name,
            s.srv_id,
            s.srv_name,
            dash(&s.srv_addr),
            s.srv_op_state,
            s.srv_admin_state,
            s.srv_uweight,
            s.srv_iweight,
            s.srv_last_change_secs,
            s.srv_check_status,
            s.srv_check_result,
            s.srv_check_health,
            s.srv_check_state & 0x0F,
            s.srv_agent_state & 0x1F,
            s.bk_f_forced_id,
            s.srv_f_forced_id,
            dash(&s.srv_fqdn),
            s.srv_port,
            dash(&s.srv_record),
            s.srv_use_ssl,
            s.srv_check_port,
            dash(&s.srv_check_addr),
            dash(&s.srv_agent_addr),
            s.srv_agent_port,
        ));
    }
    out
}

/// `show backend`.
pub fn render_backends(names: &[String]) -> String {
    let mut out = String::from("# name\n");
    for n in names {
        out.push_str(n);
        out.push('\n');
    }
    out
}

/// `show servers conn`, in HAProxy's columns. Only the connections in use are known: the idle
/// ones are kept per thread by the workers and are not counted, so their columns are zero, and
/// `used_max` is the current value (the highest is not kept).
pub fn render_servers_conn(conns: &crate::ServerConns) -> String {
    let threads = conns.threads;
    let mut out = format!(
        "# bkname/svname bkid/svid addr port - purge_delay served used_cur used_max need_est idle_sess unsafe_nb safe_nb idle_lim idle_cur idle_per_thr[{threads}]\n"
    );
    for c in &conns.rows {
        let idle: String = (0..threads).map(|_| " 0").collect();
        out.push_str(&format!(
            "{}/{} {}/{} {} {} - 0 {u} {u} {u} 0 0 0 0 0 0{idle}\n",
            c.be_name,
            c.srv_name,
            c.be_id,
            c.srv_id,
            c.addr,
            c.port,
            u = c.used,
        ));
    }
    out
}

/// `show libs`: one package per line, `<name> <version>`, after a header line.
pub fn render_libs(libs: &[(String, String)]) -> String {
    let mut out = String::from("# name version\n");
    for (name, version) in libs {
        out.push_str(&format!("{name} {version}\n"));
    }
    out
}

/// `show cli sockets`: the header of HAProxy, then `<address> <level> <processes>`.
pub fn render_cli_sockets(sockets: &[crate::CliSocket]) -> String {
    let mut out = String::from("# socket lvl processes\n");
    for s in sockets {
        out.push_str(&format!("{} {} all\n", s.address, s.level.as_str()));
    }
    out
}

/// `show resolvers`.
pub(crate) fn render_resolvers(resolvers: &[Resolver]) -> String {
    if resolvers.is_empty() {
        return "No resolvers found\n".into();
    }
    let mut out = String::new();
    for r in resolvers {
        out.push_str(&format!("Resolvers section {}\n", r.id));
        for (server, counters) in &r.servers {
            out.push_str(&format!(" nameserver {server}:\n"));
            for (name, n) in counters {
                out.push_str(&format!("  {:<14}{n}\n", format!("{name}:")));
            }
        }
    }
    out
}

/// `show activity`. HAProxy's counters have no equivalent here, so this is the loop lag of the
/// worst thread and the overload level, one `name: value` line each. Not parsed by tools: its
/// field names and layout are not HAProxy's.
pub fn render_activity(a: &Activity) -> String {
    format!("loop_lag_max_ms: {}\noverload_level: {}\n", a.loop_lag_max_ms, a.overload)
}

/// `show threads`. HAProxy dumps each thread's internal state; this runtime exports only the
/// worst loop lag, so the output says so. Not parsed by tools.
pub fn render_threads(a: &Activity) -> String {
    format!(
        "# threads: {}\n# per-thread loop lag is not exported; the worst thread is reported\nloop_lag_max_ms: {}\noverload_level: {}\n",
        a.threads, a.loop_lag_max_ms, a.overload
    )
}

/// The reply to an unknown command, built as `cli.c` does: the first word is quoted, then up to
/// five documented commands whose first word is closest to it.
pub fn unknown_command(words: &[String]) -> String {
    let first = words.first().map(String::as_str).unwrap_or("");
    let mut out = format!(
        "Unknown command: '{first}', but maybe one of the following ones is a better match:\n"
    );
    // A long word is not a mistyped command; stop once it passes the bound so suggestions stay
    // stack-allocated and bounded in time.
    let mut first_chars = ['\0'; MAX_SUGGESTED_WORD];
    let mut len = 0usize;
    for ch in first.chars() {
        if len == MAX_SUGGESTED_WORD {
            return out;
        }
        first_chars[len] = ch;
        len += 1;
    }
    // Only near misses are worth listing; a word far from every command lists nothing.
    let threshold = (len / 2).max(2);
    let mut best = [(usize::MAX, ""); 5];
    let mut count = 0usize;
    let mut prev_head: Option<(&str, usize)> = None;
    for (name, _) in crate::keywords::DOCUMENTED {
        let head = name.split(' ').next().unwrap_or("");
        let dist = match prev_head {
            Some((h, d)) if h == head => d,
            _ => {
                let d = if len.abs_diff(head.len()) > threshold {
                    usize::MAX
                } else {
                    edit_distance(&first_chars[..len], head)
                };
                prev_head = Some((head, d));
                d
            }
        };
        if dist > threshold {
            continue;
        }
        let entry = (dist, *name);
        if best[..count].contains(&entry) {
            continue;
        }
        if count < best.len() {
            best[count] = entry;
            count += 1;
        } else if entry < best[count - 1] {
            best[count - 1] = entry;
        } else {
            continue;
        }
        let mut i = count - 1;
        while i > 0 && best[i] < best[i - 1] {
            best.swap(i, i - 1);
            i -= 1;
        }
    }
    for (_, name) in &best[..count] {
        out.push_str("  ");
        out.push_str(name);
        out.push('\n');
    }
    out
}

/// The longest word that gets suggestions.
const MAX_SUGGESTED_WORD: usize = 64;

fn edit_distance(a: &[char], b: &str) -> usize {
    let m = a.len();
    let mut buf_a = [0usize; MAX_SUGGESTED_WORD + 1];
    let mut buf_b = [0usize; MAX_SUGGESTED_WORD + 1];
    let (mut prev, mut cur) = (&mut buf_a[..=m], &mut buf_b[..=m]);
    for (j, slot) in prev.iter_mut().enumerate() {
        *slot = j;
    }
    for (i, cb) in b.chars().enumerate() {
        cur[0] = i + 1;
        for j in 0..m {
            let sub = prev[j] + usize::from(a[j] != cb);
            cur[j + 1] = sub.min(prev[j + 1] + 1).min(cur[j] + 1);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[m]
}

/// `help`: the commands a session at `level` may run.
pub fn render_help(level: crate::Level, topic: Option<&str>) -> String {
    let mut out = String::new();
    match topic {
        None => {
            out.push_str("The following commands are valid at this level:\n");
            for (name, required) in crate::keywords::DOCUMENTED {
                if *required <= level {
                    out.push_str(&format!("  {name}\n"));
                }
            }
        }
        Some(t) => {
            out.push_str("The following commands match:\n");
            for (name, required) in crate::keywords::DOCUMENTED {
                if name.starts_with(t) {
                    out.push_str(&format!("  {name} (level {})\n", required.as_str()));
                }
            }
        }
    }
    out
}
