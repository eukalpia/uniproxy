//! The access-log line of a connection that failed before any request, in its PROXY header or its
//! TLS handshake (HAProxy 8.2.5). `log.error_format` gives its layout.

use std::cell::RefCell;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conn_error::ConnError;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx;
use uniproxy_acl::fact::Fact;
use uniproxy_acl::sample::Sample;
use uniproxy_config::model::LogFormat;
use uniproxy_core::greeting::Ends;
use uniproxy_log::{FailRecord, Level, LogHandle, log_failure};
use uniproxy_rules::LogFmt;
use uniproxy_rules::logfmt::{LogInfo, LogTime};

/// Writes the lines of failed connections, for the sites and the TCP listeners alike.
pub struct FailureLog {
    layout: Layout,
    /// `log.format_sd`: the structured data of the syslog copy.
    sd: Option<LogFmt>,
    level: Level,
}

enum Layout {
    /// HAProxy's short line.
    Short,
    Json,
    Format(LogFmt),
}

thread_local! {
    /// The line and its structured data, reused.
    static SCRATCH: RefCell<(Vec<u8>, Vec<u8>, Scratch)> = RefCell::default();
}

impl FailureLog {
    pub fn of(error_format: &LogFormat, format_sd: Option<&str>, separate_errors: bool, acls: &AclSet) -> Result<FailureLog, String> {
        let layout = match error_format {
            LogFormat::Default => Layout::Short,
            LogFormat::Json => Layout::Json,
            LogFormat::Haproxy(text) => Layout::Format(LogFmt::compile_log(text, acls).map_err(|e| format!("log.error_format: {e}"))?),
        };
        let sd = format_sd.map(|text| LogFmt::compile_sd(text, acls).map_err(|e| format!("log.format_sd: {e}"))).transpose()?;
        Ok(FailureLog { layout, sd, level: if separate_errors { Level::Err } else { Level::Info } })
    }

    /// The client at `ends` has got no further than `error` at `frontend`. Like every line this
    /// one is dropped and counted when the log cannot keep up.
    pub fn write(&self, log: &LogHandle, frontend: &str, ends: Ends, error: ConnError) {
        let ts = SystemTime::now();
        let failed = Failed { ends, frontend, at: ts.duration_since(UNIX_EPOCH).unwrap_or_default(), error };
        let short = FailRecord { ts, client: ends.client, frontend, message: error.message() };
        SCRATCH.with(|cell| {
            let (text, sd_text, scratch) = &mut *cell.borrow_mut();
            sd_text.clear();
            if let Some(sd) = self.sd.as_ref().filter(|_| log.wants_sd()) {
                sd.render_log(&failed, &failed, scratch, sd_text);
            }
            match &self.layout {
                Layout::Short => log_failure(log, self.level, sd_text, &short, false),
                Layout::Json => log_failure(log, self.level, sd_text, &short, true),
                Layout::Format(fmt) => {
                    text.clear();
                    fmt.render_log(&failed, &failed, scratch, text);
                    log.log_sd_at(self.level, |lb| lb.push_logline(sd_text), |lb| lb.push_logline(text));
                }
            }
        });
    }
}

/// What a format can say of the failed connection.
struct Failed<'a> {
    ends: Ends,
    frontend: &'a str,
    at: Duration,
    error: ConnError,
}

impl LogInfo for Failed<'_> {
    fn accept_date(&self) -> Option<LogTime> {
        Some(LogTime::from(self.at))
    }
    fn client_addr(&self) -> Option<uniproxy_addr::Addr> {
        Some(self.ends.client)
    }
    fn frontend_addr(&self) -> Option<uniproxy_addr::Addr> {
        self.ends.local
    }
    fn frontend_name(&self) -> Option<&[u8]> {
        Some(self.frontend.as_bytes())
    }
}

impl Ctx for Failed<'_> {
    fn src(&self) -> Option<SocketAddr> {
        self.ends.client.inet()
    }
    fn dst(&self) -> Option<SocketAddr> {
        self.ends.local?.inet()
    }
    fn fact(&self, which: Fact) -> Option<Sample<'_>> {
        match which {
            Fact::ClientError => Some(Sample::Int(self.error.id())),
            Fact::ClientErrorName => Some(Sample::Str(self.error.name().as_bytes().into())),
            Fact::ClientErrorText => Some(Sample::Str(self.error.message().as_bytes().into())),
            Fact::FrontendName => Some(Sample::Str(self.frontend.as_bytes().into())),
            _ => None,
        }
    }
}
