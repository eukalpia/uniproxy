//! The bad messages of `show errors`, from the store of the statistics.

use uniproxy_api::{ErrorReport, ErrorSide};
use uniproxy_stats::errors::{self, Side};
use uniproxy_time::Civil;

pub(super) fn reports() -> Vec<ErrorReport> {
    errors::all()
        .into_iter()
        .map(|e| ErrorReport {
            when: when(e.at_ms),
            proxy: e.proxy,
            side: match e.side {
                Side::Request => ErrorSide::Request,
                Side::Response => ErrorSide::Response,
            },
            reason: e.reason,
            client: e.client,
            server: e.server,
            length: e.length,
            position: e.position,
            data: e.data,
        })
        .collect()
}

/// `04/Mar/2009:15:46:56.081`, in UTC.
fn when(ms: u64) -> String {
    let c = Civil::at((ms / 1000) as i64);
    format!(
        "{:02}/{}/{}:{:02}:{:02}:{:02}.{:03}",
        c.day,
        uniproxy_time::month_abbr(c.month),
        c.year,
        c.hour,
        c.minute,
        c.second,
        ms % 1000
    )
}
