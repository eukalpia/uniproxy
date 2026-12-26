//! The statistics page that a site serves (`stats` of a route): the numbers of `show stat`, and what
//! the visitor may do to servers. Who may see and do it is for the site to say.

mod act;
mod html;

use std::time::Instant;

use uniproxy_api::{Format, StatRow, schema, stat_begin, stat_end, stat_row};
use uniproxy_core::overview::Overview;
use uniproxy_core::stats_page::{Act, Form, Keeper, Page, Told, TooLarge, View, covers};

use crate::api::stat;

/// All sites and TCP listeners of the process, for their statistics pages.
pub struct StatsKeeper {
    proxies: Vec<Overview>,
    threads: usize,
    started: Instant,
}

impl StatsKeeper {
    pub fn new(proxies: Vec<Overview>, threads: usize) -> StatsKeeper {
        StatsKeeper { proxies, threads, started: Instant::now() }
    }

    /// Calls `put` with the rows that `view` of `page` is about.
    fn rows(&self, page: &Page, view: &View, put: &mut dyn FnMut(&StatRow)) {
        let find = view.find.as_ref().map(|f| f.to_ascii_lowercase());
        stat::each(&self.proxies, &mut |row| {
            let name = row.cell("pxname");
            let wanted = page.shows(name) && find.as_ref().is_none_or(|f| name.to_ascii_lowercase().contains(f)) && !is_hidden(&row, view);
            if wanted {
                put(&row);
            }
        });
    }
}

/// `;up` hides the servers that take nobody because they are down or in maintenance, `;no-maint`
/// the latter only.
fn is_hidden(row: &StatRow, view: &View) -> bool {
    if row.kind != uniproxy_api::ProxyKind::Server {
        return false;
    }
    let status = row.cell("status");
    let (maint, down) = (status.starts_with("MAINT"), status.starts_with("DOWN"));
    maint && (view.no_maint || view.only_up) || down && view.only_up
}

impl Keeper for StatsKeeper {
    fn style(&self) -> &'static str {
        html::STYLE
    }

    fn write(&self, page: &Page, view: &View, most: usize) -> Result<String, TooLarge> {
        let format = match view.form {
            Form::Html => return html::write(self, page, view, most),
            Form::Schema => return Ok(schema::SCHEMA.to_owned()),
            Form::Csv => Format::Default,
            Form::Typed => Format::Typed,
            Form::Json => Format::Json,
        };
        let (mut out, mut first) = (stat_begin(format), true);
        self.rows(page, view, &mut |row| {
            // (What is too much already does not grow.)
            if out.len() <= most {
                stat_row(&mut out, row, first, format);
                first = false;
            }
        });
        out.push_str(stat_end(format));
        if out.len() <= most { Ok(out) } else { Err(TooLarge) }
    }

    fn act(&self, page: &Page, act: &Act) -> Told {
        act::run(&self.proxies, page, act)
    }

    fn unknown<'p>(&self, page: &'p Page) -> Vec<&'p str> {
        let has = |name: &str| {
            let frontends = self.proxies.iter().flat_map(|p| p.frontends.iter().map(|g| g.name()));
            let backends = self.proxies.iter().flat_map(|p| p.stats.backend_names());
            frontends.chain(backends).any(|n| covers(name, n))
        };
        page.scope.iter().map(String::as_str).filter(|name| !has(name)).collect()
    }
}

#[cfg(test)]
mod tests;
