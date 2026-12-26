//! The page as HTML: a table for each frontend and backend. It works without a script and loads
//! nothing. All that comes from a configuration goes through [`Text`].

use std::fmt::{self, Display, Write as _};

use uniproxy_api::{ProxyKind, StatRow};
use uniproxy_core::stats_page::{Deed, Page, Told, TooLarge, View};

use super::StatsKeeper;

pub(super) const STYLE: &str = include_str!("style.css");

/// The longest `scope=` (as HAProxy).
const FIND_MAX: usize = 20;

/// Text in the page or in an attribute with quotes: no character of it means anything to HTML.
struct Text<'a>(&'a str);

impl Display for Text<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for c in self.0.chars() {
            match c {
                '&' => f.write_str("&amp;")?,
                '<' => f.write_str("&lt;")?,
                '>' => f.write_str("&gt;")?,
                '"' => f.write_str("&quot;")?,
                '\'' => f.write_str("&#39;")?,
                c if c.is_control() => f.write_char('\u{fffd}')?,
                c => f.write_char(c)?,
            }
        }
        Ok(())
    }
}

/// A link to the page with other settings than `view` has. What was told is not told again.
struct Link<'a> {
    page: &'a Page,
    only_up: bool,
    no_maint: bool,
    no_refresh: bool,
    find: Option<&'a str>,
    /// `;csv` and the like.
    form: &'static str,
}

impl<'a> Link<'a> {
    fn like(page: &'a Page, view: &'a View) -> Link<'a> {
        Link { page, only_up: view.only_up, no_maint: view.no_maint, no_refresh: view.no_refresh, find: view.find.as_deref(), form: "" }
    }
}

impl Display for Link<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", Text(&self.page.uri), self.form)?;
        for (on, option) in [(self.only_up, ";up"), (self.no_maint, ";no-maint"), (self.no_refresh, ";norefresh")] {
            if on {
                f.write_str(option)?;
            }
        }
        match self.find {
            Some(find) => write!(f, ";scope={}", Text(find)),
            None => Ok(()),
        }
    }
}

pub(super) fn write(keeper: &StatsKeeper, page: &Page, view: &View, most: usize) -> Result<String, TooLarge> {
    let mut out = String::new();
    head(&mut out, keeper, page, view);
    let mut tables = Tables { page, view, open: None, of_sockets: false };
    keeper.rows(page, view, &mut |row| {
        if out.len() <= most {
            tables.row(&mut out, row);
        }
    });
    tables.close(&mut out);
    out.push_str("</main></body></html>\n");
    if out.len() <= most { Ok(out) } else { Err(TooLarge) }
}

/// Writing into a string does not fail.
macro_rules! put {
    ($out:expr, $($text:tt)*) => { _ = write!($out, $($text)*) };
}

fn head(out: &mut String, keeper: &StatsKeeper, page: &Page, view: &View) {
    let title = Text(page.title.as_deref().unwrap_or("UniProxy statistics"));
    put!(out, "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>{title}");
    if let Some(node) = &page.node {
        put!(out, " on {}", Text(node));
    }
    put!(out, "</title><link rel=\"icon\" href=\"data:,\"><style>{STYLE}</style></head>\n<body><header><h1>{title}</h1>\n<p>");
    let version = page.version.then_some(concat!("version ", env!("CARGO_PKG_VERSION")));
    let node = page.node.as_ref().map(|n| format!("node {}", Text(n)));
    let up = keeper.started.elapsed().as_secs();
    let facts = [node, version.map(str::to_owned), Some(format!("up for {}", Span(up))), Some(format!("{} threads", keeper.threads))];
    out.push_str(&facts.into_iter().flatten().collect::<Vec<_>>().join(" &middot; "));
    if page.node.is_some() {
        // As HAProxy: they tell one process from the next after a reload.
        for (name, id) in ["master-id", "worker-id"].iter().zip(uniproxy_acl::fetch::process_ids()).filter_map(|(name, id)| Some((name, id?))) {
            put!(out, " &middot; {name} {}", Text(id));
        }
    }
    put!(out, "</p>\n");
    if let Some(d) = &page.description {
        put!(out, "<p>{}</p>\n", Text(d));
    }
    put!(out, "</header>\n");
    links(out, page, view);
    if let Some(told) = view.told {
        let (class, text) = match told {
            Told::Done => ("good", "The action was carried out."),
            Told::Nothing => ("", "Nothing has changed."),
            Told::Partly => ("bad", "The action was carried out for some of the servers only: the others are not known, or it is not for them."),
            Told::Wrong => ("bad", "The action was not carried out: the action, the backend or the servers are not known."),
            Told::TooMuch => ("bad", "The action was not carried out: too many servers at once. Choose fewer."),
            Told::Denied => ("bad", "The action was refused. If the page was open for long, the process may have been restarted meanwhile: try again from here."),
            Told::Unknown => ("bad", "The result of the action is not known."),
        };
        put!(out, "<p class=\"told {class}\" role=\"status\">{text} <a href=\"{}\">Dismiss</a></p>\n", Link::like(page, view));
    }
    put!(out, "<main>\n");
}

fn links(out: &mut String, page: &Page, view: &View) {
    let now = || Link::like(page, view);
    put!(out, "<nav><a href=\"{}\">Refresh now</a>", now());
    if view.only_up {
        put!(out, " <a href=\"{}\">Show all servers</a>", Link { only_up: false, ..now() });
    } else {
        put!(out, " <a href=\"{}\">Hide servers that are down</a>", Link { only_up: true, ..now() });
    }
    if page.refreshes {
        let text = if view.no_refresh { "Refresh by itself" } else { "Stop refreshing" };
        put!(out, " <a href=\"{}\">{text}</a>", Link { no_refresh: !view.no_refresh, ..now() });
    }
    for (form, text) in [(";csv", "CSV"), (";json", "JSON"), (";json-schema", "JSON schema")] {
        put!(out, " <a href=\"{}\">{text}</a>", Link { form, no_refresh: false, ..now() });
    }
    // The browser writes the query anew from the fields, so what the address has of one goes in first.
    let (path, query) = page.uri.split_once('?').unwrap_or((&page.uri, ""));
    put!(out, " <form method=\"get\" action=\"{}\">", Text(path));
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        put!(out, "<input type=\"hidden\" name=\"{}\" value=\"{}\">", Text(name), Text(value));
    }
    let find = Text(view.find.as_deref().unwrap_or(""));
    put!(out, "<label>Name has <input name=\"scope\" size=\"12\" maxlength=\"{FIND_MAX}\" value=\"{find}\"></label> <button>Find</button></form></nav>\n");
}

struct Tables<'a> {
    page: &'a Page,
    view: &'a View,
    /// There is a table that has not ended (the servers of a backend come before its own row), and
    /// whether it is in a form.
    open: Option<bool>,
    /// It is that of the addresses of a frontend (`socket_stats`).
    of_sockets: bool,
}

impl<'a> Tables<'a> {
    fn row(&mut self, out: &mut String, row: &StatRow) {
        // The addresses of a frontend have a table after its own.
        if self.of_sockets && row.kind != ProxyKind::Listener {
            self.of_sockets = false;
            self.close(out);
        }
        match row.kind {
            ProxyKind::Listener => {
                self.of_sockets = true;
                self.begin(out, row, "addresses");
                self.cells(out, row, "", row.cell("svname"));
            }
            ProxyKind::Server => {
                self.begin(out, row, "backend");
                self.cells(out, row, state_class(row.cell("status")), row.cell("svname"));
            }
            ProxyKind::Backend => {
                self.begin(out, row, "backend");
                self.cells(out, row, "sum", "Backend");
                self.close(out);
            }
            _ => {
                self.begin(out, row, "frontend");
                self.cells(out, row, "sum", "Frontend");
                self.close(out);
            }
        }
    }

    /// Whether the servers of the table can be chosen.
    fn token(&self) -> Option<&'a str> {
        self.view.token.as_deref()
    }

    fn begin(&mut self, out: &mut String, row: &StatRow, kind: &str) {
        if self.open.is_some() {
            return;
        }
        // (Without servers there is nothing to choose.)
        let token = self.token().filter(|_| row.kind == ProxyKind::Server);
        self.open = Some(token.is_some());
        put!(out, "<section><h2>{} <small>{kind}", Text(row.cell("pxname")));
        if self.page.legends {
            put!(out, ", {}, id {}", Text(row.cell("mode")), Text(row.cell("iid")));
        }
        out.push_str("</small></h2>");
        if let Some(token) = token {
            put!(out, "<form method=\"post\" action=\"{}\"><input type=\"hidden\" name=\"token\" value=\"{}\">", Link::like(self.page, self.view), Text(token));
        }
        out.push_str("<table><thead><tr>");
        out.push_str(HEADS);
        out.push_str("</thead><tbody>\n");
    }

    /// Ends the table, with the choice of an action if it is in a form.
    fn close(&mut self, out: &mut String) {
        let Some(form) = self.open.take() else { return };
        out.push_str("</tbody></table>");
        if form {
            out.push_str("<p><label>Action for the chosen servers <select name=\"action\" required><option value=\"\"></option>");
            for (deed, text) in DEEDS {
                put!(out, "<option value=\"{}\">{text}</option>", deed.word());
            }
            out.push_str("</select></label> <button>Apply</button></p></form>");
        }
        out.push_str("</section>\n");
    }

    fn cells(&self, out: &mut String, row: &StatRow, class: &str, name: &str) {
        put!(out, "<tr class=\"{class}\"><td class=\"n\">");
        match (row.kind, self.token()) {
            (ProxyKind::Server, Some(_)) => put!(out, "<label><input type=\"checkbox\" name=\"s\" value=\"{0}\"> {0}</label>", Text(name)),
            // (Where HAProxy has it: after the servers.)
            (ProxyKind::Backend, _) if self.open == Some(true) => put!(out, "{}<input type=\"hidden\" name=\"b\" value=\"{}\">", Text(name), Text(row.cell("pxname"))),
            _ => put!(out, "{}", Text(name)),
        }
        if self.page.legends && row.kind == ProxyKind::Server {
            put!(out, " <small>id {}</small>", Text(row.cell("sid")));
        }
        let cell = |name| Text(row.cell(name));
        put!(out, "<td class=\"n\">{}", cell("status"));
        if let Ok(secs) = row.cell("lastchg").parse() {
            put!(out, " <small>{}</small>", Span(secs));
        }
        put!(out, "<td>{}<td>{}<td>{}<td>{}<td>{}<td>{}<td>{}<td>{}", cell("qcur"), cell("qmax"), cell("rate"), cell("rate_max"), cell("scur"), cell("smax"), cell("slim"), cell("stot"));
        for name in ["bin", "bout"] {
            match row.cell(name).parse() {
                Ok(n) => put!(out, "<td>{}", Bytes(n)),
                Err(_) => out.push_str("<td>"),
            }
        }
        for name in ["hrsp_2xx", "hrsp_3xx", "hrsp_4xx", "hrsp_5xx", "dreq", "ereq", "econ", "eresp", "wretr", "rtime", "check_status", "chkfail", "chkdown", "weight", "act", "bck"] {
            put!(out, "<td>{}", cell(name));
        }
        out.push('\n');
    }
}

/// The heads of the columns, in two rows.
const HEADS: &str = "<th class=\"n\" rowspan=\"2\">Name<th class=\"n\" rowspan=\"2\">State<th colspan=\"2\">Queue<th colspan=\"2\">Per second<th colspan=\"4\">Sessions<th colspan=\"2\">Bytes<th colspan=\"4\">Responses<th>Denied<th colspan=\"3\">Errors<th rowspan=\"2\">Retries<th rowspan=\"2\">Response, ms<th colspan=\"3\">Checks<th rowspan=\"2\">Weight<th rowspan=\"2\">Active<th rowspan=\"2\">Backup\
<tr><th>now<th>most<th>now<th>most<th>now<th>most<th>limit<th>all<th>in<th>out<th>2xx<th>3xx<th>4xx<th>5xx<th>requests<th>requests<th>connect<th>response<th>last<th>failed<th>downs";

const DEEDS: [(Deed, &str); 13] = [
    (Deed::Ready, "Set state to READY"),
    (Deed::Drain, "Set state to DRAIN"),
    (Deed::Maint, "Set state to MAINT"),
    (Deed::ChecksOff, "Health: disable checks"),
    (Deed::ChecksOn, "Health: enable checks"),
    (Deed::HealthUp, "Health: force UP"),
    (Deed::HealthStopping, "Health: force NOLB"),
    (Deed::HealthDown, "Health: force DOWN"),
    (Deed::AgentOff, "Agent: disable checks"),
    (Deed::AgentOn, "Agent: enable checks"),
    (Deed::AgentUp, "Agent: force UP"),
    (Deed::AgentDown, "Agent: force DOWN"),
    (Deed::Shutdown, "Kill sessions"),
];

fn state_class(status: &str) -> &'static str {
    match status.split(' ').next().unwrap_or("") {
        "UP" | "no" => "up",
        "DRAIN" => "drain",
        "MAINT" => "maint",
        _ => "down",
    }
}

/// A time in seconds, by its two largest units.
struct Span(u64);

impl Display for Span {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self.0;
        match s {
            0..60 => write!(f, "{s}s"),
            60..3600 => write!(f, "{}m{:02}s", s / 60, s % 60),
            3600..86400 => write!(f, "{}h{:02}m", s / 3600, s / 60 % 60),
            _ => write!(f, "{}d{:02}h", s / 86400, s / 3600 % 24),
        }
    }
}

/// So many bytes, for a reader. (The other forms of the page have the exact number.)
struct Bytes(u64);

impl Display for Bytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const UNITS: [&str; 6] = ["KB", "MB", "GB", "TB", "PB", "EB"];
        if self.0 < 1000 {
            return write!(f, "{}", self.0);
        }
        let (mut n, mut unit) = (self.0 as f64 / 1000.0, 0);
        while n >= 999.95 && unit + 1 < UNITS.len() {
            n /= 1000.0;
            unit += 1;
        }
        write!(f, "{n:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_of_a_text_means_anything_to_html() {
        let shown = Text("<script>\"a\" & 'b'\n\0</script>").to_string();
        assert_eq!(shown, "&lt;script&gt;&quot;a&quot; &amp; &#39;b&#39;\u{fffd}\u{fffd}&lt;/script&gt;");
    }

    #[test]
    fn links_keep_what_is_chosen_and_drop_what_was_told() {
        let page = Page { uri: "/haproxy?stats&x=1".into(), ..Page::default() };
        let view = View { only_up: true, no_maint: true, no_refresh: true, find: Some("api".into()), told: Some(Told::Done), ..View::default() };
        assert_eq!(Link::like(&page, &view).to_string(), "/haproxy?stats&amp;x=1;up;no-maint;norefresh;scope=api");
        assert_eq!(Link { form: ";csv", ..Link::like(&page, &View::default()) }.to_string(), "/haproxy?stats&amp;x=1;csv");
    }

    #[test]
    fn times_and_sizes_are_short() {
        for (secs, text) in [(0, "0s"), (59, "59s"), (61, "1m01s"), (7260, "2h01m"), (93_600, "1d02h")] {
            assert_eq!(Span(secs).to_string(), text);
        }
        for (n, text) in [(0, "0"), (999, "999"), (1000, "1.0 KB"), (999_940, "999.9 KB"), (999_999, "1.0 MB"), (u64::MAX, "18.4 EB")] {
            assert_eq!(Bytes(n).to_string(), text);
        }
    }
}
