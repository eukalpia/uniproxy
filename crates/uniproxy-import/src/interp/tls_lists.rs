//! The lists `ciphers`, `ciphersuites` and `curves` of a `bind` line, a `server` line and the
//! defaults of both.
//!
//! A list only takes away: what it does not name is not spoken. So a name that this build lacks is
//! dropped with a warning, and a list with nothing left is an error.

use super::Ctx;
use crate::lexer::Word;
use uniproxy_config::model::{ListRead, TlsVersion, read_ciphers, read_ciphersuites, read_curves, suites_of_version};

/// The lists of one side, by the names of this build. `None`: all that there is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lists {
    /// The suites of TLS 1.2.
    ciphers: Option<Vec<&'static str>>,
    /// The suites of TLS 1.3.
    ciphersuites: Option<Vec<&'static str>>,
    curves: Option<Vec<&'static str>>,
}

impl Lists {
    /// Reads `opt` of the line `who`. `false`: it is none of the lists.
    pub(super) fn option(&mut self, who: &str, opt: &str, args: &[Word], i: &mut usize, line: usize, cx: &mut Ctx<'_>) -> bool {
        if !matches!(opt, "ciphers" | "ciphersuites" | "curves") {
            return false;
        }
        match args.get(*i) {
            Some(text) => self.set(&format!("{who}: {opt}"), opt, &text.text, line, cx),
            None => cx.diags.error(line, format!("{who}: {opt} без значения")),
        }
        *i += 1;
        true
    }

    /// Reads the list `text`; `label` is what the messages call it.
    pub(super) fn set(&mut self, label: &str, which: &str, text: &str, line: usize, cx: &mut Ctx<'_>) {
        let (slot, read): (_, fn(&str) -> ListRead) = match which {
            "ciphers" => (&mut self.ciphers, read_ciphers),
            "ciphersuites" => (&mut self.ciphersuites, read_ciphersuites),
            _ => (&mut self.curves, read_curves),
        };
        let ListRead { names, unknown } = read(text);
        if !unknown.is_empty() {
            cx.diags.warn(line, format!("{label}: UniProxy не поддерживает и пропускает {}", unknown.join(", ")));
        }
        if names.is_empty() {
            cx.diags.error(line, format!("{label}: не осталось ни одного поддерживаемого имени"));
        } else {
            *slot = Some(names);
        }
    }

    /// These, and those of `defaults` that are not here.
    pub(crate) fn or(&self, defaults: &Lists) -> Lists {
        let of = |own: &Option<Vec<_>>, default: &Option<Vec<_>>| own.as_ref().or(default.as_ref()).cloned();
        Lists {
            ciphers: of(&self.ciphers, &defaults.ciphers),
            ciphersuites: of(&self.ciphersuites, &defaults.ciphersuites),
            curves: of(&self.curves, &defaults.curves),
        }
    }

    pub(crate) fn is_set(&self) -> bool {
        *self != Lists::default()
    }

    /// The suites of both versions, those of TLS 1.3 first. Empty: all that there are.
    pub(crate) fn suites(&self) -> Vec<String> {
        if self.ciphers.is_none() && self.ciphersuites.is_none() {
            return Vec::new();
        }
        let of = |list: &Option<Vec<&'static str>>, version| list.clone().unwrap_or_else(|| suites_of_version(version));
        let all = of(&self.ciphersuites, TlsVersion::Tls13).into_iter().chain(of(&self.ciphers, TlsVersion::Tls12));
        all.map(str::to_owned).collect()
    }

    pub(crate) fn curves(&self) -> Vec<String> {
        self.curves.iter().flatten().map(|name| (*name).to_owned()).collect()
    }
}

