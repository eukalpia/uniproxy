//! Per-process identity written into every header: tag, hostname, pid and timezone.

use std::path::Path;

/// Fields that do not change between messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ident {
    /// `log-tag`. Empty means no tag (no `tag[pid]:` part in the header).
    pub tag: String,
    /// `log-send-hostname`. `None` means no hostname: `localhost` in RFC 3164, `-` in RFC 5424.
    pub hostname: Option<String>,
    /// Process id written in the header.
    pub pid: u32,
    /// Offset from UTC in seconds, applied to all timestamps. Zero means UTC.
    /// Local-time lookup needs libc, which this crate does not use.
    pub tz_offset_secs: i32,
}

impl Default for Ident {
    /// The tag is the program name as launched, the pid is this process, and times are UTC.
    fn default() -> Self {
        Ident {
            tag: program_name(),
            hostname: None,
            pid: std::process::id(),
            tz_offset_secs: 0,
        }
    }
}

fn program_name() -> String {
    std::env::args_os()
        .next()
        .and_then(|arg| {
            Path::new(&arg)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| "uniproxy".to_string())
}

/// Reads the system hostname without libc: `/proc/sys/kernel/hostname` or `/etc/hostname`.
/// Returns `None` when neither is readable. Callers can set `Ident::hostname` directly.
pub fn system_hostname() -> Option<String> {
    ["/proc/sys/kernel/hostname", "/etc/hostname"]
        .iter()
        .find_map(|path| {
            let text = std::fs::read_to_string(path).ok()?;
            let name = text.trim();
            (!name.is_empty()).then(|| name.to_string())
        })
}
