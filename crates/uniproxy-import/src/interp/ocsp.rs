//! `ocsp-update.*` of the global section, and the names that two of them had before.

use std::time::Duration;

use uniproxy_config::model::OcspUpdate;

use super::Ctx;
use crate::lexer::Word;

/// Handles a keyword of this module. `false`: not one of them.
pub(crate) fn global(kw: &str, args: &[Word], line: usize, cx: &mut Ctx<'_>) -> bool {
    let Some(what) = kw.strip_prefix("ocsp-update.").or_else(|| kw.strip_prefix("tune.ssl.ocsp-update.")) else { return false };
    let [word] = args else {
        cx.diags.error(line, format!("{kw} принимает одно значение, получено {}", args.len()));
        return true;
    };
    let value = word.text.as_str();
    let seconds = || match value.parse() {
        Ok(n @ 1..=crate::time::MAX_SECONDS) => Ok(Duration::from_secs(n)),
        _ => Err(format!("число секунд от 1, а не \"{value}\"")),
    };
    let switch = || match value {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err(format!("on или off, а не \"{value}\"")),
    };
    let ocsp = &mut cx.tls_defaults.ocsp;
    let done = match what {
        "mode" => switch().map(|on| ocsp.update = on),
        "disable" => switch().map(|off| ocsp.disabled = off),
        "mindelay" => seconds().map(|d| ocsp.min_delay = Some(d)),
        "maxdelay" => seconds().map(|d| ocsp.max_delay = Some(d)),
        "timeout" => crate::time::parse_ms(value).map(|ms| ocsp.timeout = Some(Duration::from_millis(ms))).map_err(|e| e.to_string()),
        "httpproxy" => {
            ocsp.proxy = Some(format!("http://{value}"));
            Ok(())
        }
        _ => return false,
    };
    let usual = OcspUpdate::default();
    let (min, max) = (ocsp.min_delay.unwrap_or(usual.min_delay), ocsp.max_delay.unwrap_or(usual.max_delay));
    if let Err(e) = done {
        cx.diags.error(line, format!("{kw}: {e}"));
    } else if what.ends_with("delay") && min > max {
        cx.diags.error(line, format!("{kw}: mindelay больше maxdelay"));
    }
    true
}

/// What the global section says of the updating of OCSP answers.
#[derive(Debug, Clone, Default)]
pub struct Ocsp {
    update: bool,
    disabled: bool,
    min_delay: Option<Duration>,
    max_delay: Option<Duration>,
    timeout: Option<Duration>,
    proxy: Option<String>,
}

impl Ocsp {
    /// The value of `tls.ocsp`; `None` when it is that of the defaults.
    pub fn written(&self) -> Option<String> {
        let mut parts = Vec::new();
        if self.update && !self.disabled {
            parts.push("update: true".to_string());
        }
        for (key, time) in [("min_delay", self.min_delay), ("max_delay", self.max_delay), ("timeout", self.timeout)] {
            parts.extend(time.map(|t| format!("{key}: {}", crate::emit::quote(&crate::time::format_ms(t.as_millis() as u64)))));
        }
        parts.extend(self.proxy.as_ref().map(|p| format!("proxy: {}", crate::emit::quote(p))));
        (!parts.is_empty()).then(|| format!("{{{}}}", parts.join(", ")))
    }
}
