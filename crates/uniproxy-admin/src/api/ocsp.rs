//! The stapled responses of the listener, for `show|set|update ssl ocsp-response` and `show ssl
//! ocsp-updates`. The certificates are kept by `uniproxy-tls`; this formats what it reports.

use std::time::{SystemTime, UNIX_EPOCH};

use uniproxy_api::{OcspEntry, OcspFiles, ocsp::UpdateView};
use uniproxy_time::{Civil, month_abbr};

use super::Api;

impl OcspFiles for Api<'_> {
    fn entries(&self) -> Vec<OcspEntry> {
        self.admin.certs.staples().into_iter().map(|row| OcspEntry {
            update: update_view(self.admin.certs.update_state(&row.path)),
            this_update: text_time(row.this_update),
            next_update: text_time(row.next_update),
            next_update_log: log_time(row.next_update),
            next_update_secs: row.next_update,
            path: row.path,
            cert_id_der: row.cert_id_der,
            name_hash: row.name_hash,
            key_hash: row.key_hash,
            serial: row.serial,
            response_base64: row.response_base64,
        })
        .collect()
    }

    fn set(&mut self, response: &str) -> Result<String, String> {
        self.admin.certs.set_staple_base64(response, now())
    }

    fn ask_update(&mut self, file: &str) -> Result<String, String> {
        self.admin.certs.ask_update(file)?;
        Ok(format!("OCSP Response update requested for '{file}'; see 'show ssl ocsp-updates'\n"))
    }
}

fn update_view(state: Option<uniproxy_tls::UpdateState>) -> UpdateView {
    let Some(s) = state else { return UpdateView { status_text: "Unknown".into(), last_update_log: String::new(), ..UpdateView::default() } };
    UpdateView {
        status: s.status.code(),
        status_text: s.status.text().to_string(),
        successes: s.successes,
        failures: s.failures,
        last_update_log: s.last_update.map(log_time).unwrap_or_default(),
    }
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// `May 27 15:43:38 2021 GMT`, the day padded with a space as OpenSSL prints it.
fn text_time(secs: i64) -> String {
    let c = Civil::at(secs);
    format!("{} {:>2} {:02}:{:02}:{:02} {} GMT", month_abbr(c.month), c.day, c.hour, c.minute, c.second, c.year)
}

/// `30/Jan/2023:00:08:09 +0000`, as the log and the updates list print a time.
fn log_time(secs: i64) -> String {
    let c = Civil::at(secs);
    format!("{:02}/{}/{}:{:02}:{:02}:{:02} +0000", c.day, month_abbr(c.month), c.year, c.hour, c.minute, c.second)
}
