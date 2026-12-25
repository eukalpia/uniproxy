//! The ACME certificates as the runtime sees them: `acme status`, `acme renew` and
//! `acme challenge_ready` (management.txt 9.3). The backend keeps the state; this file renders it.

/// The state of an ACME task (`acme status`, column 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcmeState {
    Running,
    Scheduled,
    Stopped,
}

impl AcmeState {
    fn word(self) -> &'static str {
        match self {
            AcmeState::Running => "Running",
            AcmeState::Scheduled => "Scheduled",
            AcmeState::Stopped => "Stopped",
        }
    }
}

/// One certificate that ACME manages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeRow {
    /// The certificate's name, as the configuration gives it.
    pub name: String,
    /// The `acme` section it uses (`tls` for the global one).
    pub section: String,
    pub state: AcmeState,
    /// Expiry, seconds since the epoch, when the certificate is there.
    pub expires: Option<i64>,
    /// When the next task is scheduled, seconds since the epoch.
    pub scheduled: Option<i64>,
}

/// The ACME control of a backend: the rows of `acme status`, and the two actions. The actions take
/// `&self`: the state is shared with the ACME tasks, which change it.
pub trait AcmeControl {
    /// Every certificate with ACME, in configuration order.
    fn rows(&self) -> Vec<AcmeRow>;
    /// `acme renew <certificate>`: starts a task now. Refused while one runs for it.
    fn renew(&self, cert: &str) -> Result<String, String>;
    /// `acme challenge_ready <certificate> domain <domain>`: the TXT record for `domain` is there.
    /// Returns the number of acknowledgements still awaited.
    fn challenge_ready(&self, cert: &str, domain: &str) -> Result<String, String>;
}

/// The header and the rows of `acme status`, tab separated.
pub fn render_status(rows: &[AcmeRow], now: i64) -> String {
    let mut out = String::from(
        "# certificate\tsection\tstate\texpiration date (UTC)\texpires in\tscheduled date (UTC)\tscheduled in\n",
    );
    for r in rows {
        let expires = r.expires.map_or("-".to_string(), iso);
        let expires_in = r.expires.map_or("-".to_string(), |t| relative(t - now));
        let scheduled = r.scheduled.map_or("-".to_string(), iso);
        // A running task has nothing to wait for.
        let scheduled_in = match (r.state, r.scheduled) {
            (AcmeState::Running, _) => "0d".to_string(),
            (_, Some(t)) => relative(t - now),
            (_, None) => "-".to_string(),
        };
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            r.name,
            r.section,
            r.state.word(),
            expires,
            expires_in,
            scheduled,
            scheduled_in
        ));
    }
    out
}

/// `2025-08-04T11:50:54Z`.
fn iso(secs: i64) -> String {
    // Days since the epoch to a civil date (H. Hinnant's algorithm), without a dependency.
    let days = secs.div_euclid(86_400);
    let of_day = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year,
        month,
        day,
        of_day / 3600,
        of_day % 3600 / 60,
        of_day % 60
    )
}

/// `89d 23h01m13s`, and `0d` for a time that is past (HAProxy shows 0d for an expired one).
fn relative(secs: i64) -> String {
    if secs <= 0 {
        return "0d".to_string();
    }
    let days = secs / 86_400;
    let h = secs % 86_400 / 3600;
    let m = secs % 3600 / 60;
    let s = secs % 60;
    format!("{days}d {h}h{m:02}m{s:02}s")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_has_the_documented_columns_and_formats() {
        let rows = vec![
            AcmeRow {
                name: "ecdsa.pem".into(),
                section: "LE".into(),
                state: AcmeState::Running,
                expires: Some(1_579_340_272),
                scheduled: Some(1_579_124_272),
            },
            AcmeRow {
                name: "foobar.pem.rsa".into(),
                section: "LE".into(),
                state: AcmeState::Scheduled,
                expires: Some(1_754_308_254),
                scheduled: Some(1_753_660_255),
            },
        ];
        let text = render_status(&rows, 1_754_308_254 - 89 * 86_400 - 23 * 3600 - 60 - 13);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0].split('\t').count(), 7);
        let f: Vec<&str> = lines[1].split('\t').collect();
        assert_eq!(f[2], "Running");
        assert_eq!(f[6], "0d");
        let f: Vec<&str> = lines[2].split('\t').collect();
        assert_eq!(f[3], "2025-08-04T11:50:54Z");
        assert_eq!(f[4], "89d 23h01m13s");
        assert_eq!(f[5], "2025-07-27T23:50:55Z");
    }

    #[test]
    fn an_expired_certificate_is_0d() {
        assert_eq!(relative(-5), "0d");
    }
}
