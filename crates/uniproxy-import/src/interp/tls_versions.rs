//! Which versions of TLS a side may speak: `ssl-min-ver`, `ssl-max-ver`, `force-tlsv13`,
//! `no-tlsv12` and the like, of a `bind` line, a `server` line and the defaults of both.

use super::Ctx;
use crate::lexer::Word;
use uniproxy_config::model::TlsVersion;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Versions {
    min: Option<TlsVersion>,
    max: Option<TlsVersion>,
    no_tls12: bool,
    no_tls13: bool,
}

impl Versions {
    /// Reads `opt` of the line `who`. `false`: it says nothing of versions.
    pub(super) fn option(&mut self, who: &str, opt: &str, args: &[Word], i: &mut usize, line: usize, cx: &mut Ctx<'_>) -> bool {
        match opt {
            "ssl-min-ver" | "ssl-max-ver" => {
                let version = args.get(*i).map(|w| w.text.as_str());
                *i += 1;
                let version = match version {
                    Some("TLSv1.2") => TlsVersion::Tls12,
                    Some("TLSv1.3") => TlsVersion::Tls13,
                    Some(old @ ("SSLv3" | "TLSv1.0" | "TLSv1.1")) => {
                        cx.diags.error(line, format!("{who}: {opt} {old}: UniProxy не принимает TLS ниже 1.2"));
                        return true;
                    }
                    Some(other) => {
                        cx.diags.error(line, format!("{who}: {opt} \"{other}\": ожидалось TLSv1.2 или TLSv1.3"));
                        return true;
                    }
                    None => {
                        cx.diags.error(line, format!("{who}: {opt} без значения"));
                        return true;
                    }
                };
                *(if opt == "ssl-min-ver" { &mut self.min } else { &mut self.max }) = Some(version);
            }
            "force-tlsv12" => (self.min, self.max) = (Some(TlsVersion::Tls12), Some(TlsVersion::Tls12)),
            "force-tlsv13" => (self.min, self.max) = (Some(TlsVersion::Tls13), Some(TlsVersion::Tls13)),
            "no-tlsv12" => self.no_tls12 = true,
            "no-tlsv13" => self.no_tls13 = true,
            // Never spoken, so turning them off changes nothing.
            "no-sslv3" | "no-tlsv10" | "no-tlsv11" => {}
            "force-sslv3" | "force-tlsv10" | "force-tlsv11" => cx.diags.error(
                line,
                format!("{who}: параметр \"{opt}\" не переносится: UniProxy не говорит по SSLv3, TLS 1.0 и TLS 1.1 (только TLS 1.2 и 1.3)"),
            ),
            _ => return false,
        }
        true
    }

    /// These, and those of `defaults` where they say nothing.
    pub(crate) fn or(self, defaults: Versions) -> Versions {
        Versions {
            min: self.min.or(defaults.min),
            max: self.max.or(defaults.max),
            no_tls12: self.no_tls12 || defaults.no_tls12,
            no_tls13: self.no_tls13 || defaults.no_tls13,
        }
    }

    pub(crate) fn is_set(self) -> bool {
        self != Versions::default()
    }

    /// The lowest and the highest version, as HAProxy finds them: `no-…` counts only where neither
    /// `ssl-min-ver` nor `ssl-max-ver` is. `None`: no version is left, and that is told.
    pub(crate) fn range(self, line: usize, cx: &mut Ctx<'_>) -> Option<(TlsVersion, TlsVersion)> {
        let bounds = self.min.is_some() || self.max.is_some();
        if bounds && (self.no_tls12 || self.no_tls13) {
            cx.diags.warn(line, "no-tlsv12 и no-tlsv13 не действуют рядом с ssl-min-ver, ssl-max-ver и force-…, как и в HAProxy");
        }
        let lowest = match self.min {
            None if !bounds && self.no_tls12 => TlsVersion::Tls13,
            min => min.unwrap_or_default(),
        };
        let highest = match self.max {
            None if !bounds && self.no_tls13 => TlsVersion::Tls12,
            max => max.unwrap_or(TlsVersion::Tls13),
        };
        if lowest > highest {
            cx.diags.error(line, "ssl-min-ver, ssl-max-ver, no-tlsv12 и no-tlsv13 не оставляют ни одной версии TLS");
            return None;
        }
        Some((lowest, highest))
    }
}
