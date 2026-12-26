//! The lists `ciphers`, `ciphersuites`, `curves`, `sigalgs` and `client-sigalgs` of a `bind` line,
//! a `server` line and the defaults of both.
//!
//! A cipher list only takes away: what it does not name is not spoken, so a name that this build
//! lacks is dropped with a warning. A signature list is not shortened: a name that rustls cannot
//! use is an error that names the possible ones.

use super::Ctx;
use crate::lexer::Word;
use uniproxy_config::model::{ListRead, TlsVersion, read_ciphers, read_ciphersuites, read_curves, read_sigalgs, suites_of_version};

/// The lists of one side, by the names of this build. `None`: all that there is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lists {
    /// The suites of TLS 1.2.
    ciphers: Option<Vec<&'static str>>,
    /// The suites of TLS 1.3.
    ciphersuites: Option<Vec<&'static str>>,
    curves: Option<Vec<&'static str>>,
    sigalgs: Option<Vec<String>>,
    client_sigalgs: Option<Vec<String>>,
}

impl Lists {
    /// Reads `opt` of the line `who`. `false`: it is none of the lists.
    pub(super) fn option(&mut self, who: &str, opt: &str, args: &[Word], i: &mut usize, line: usize, cx: &mut Ctx<'_>) -> bool {
        if !matches!(opt, "ciphers" | "ciphersuites" | "curves" | "sigalgs" | "client-sigalgs") {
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
        if let "sigalgs" | "client-sigalgs" = which {
            match read_sigalgs(text) {
                Ok(names) => *(if which == "sigalgs" { &mut self.sigalgs } else { &mut self.client_sigalgs }) = Some(names),
                Err(e) => cx.diags.error(line, format!("{label}: {e}")),
            }
            return;
        }
        let (slot, read): (_, fn(&str) -> ListRead) = match which {
            "ciphers" => (&mut self.ciphers, read_ciphers),
            "ciphersuites" => (&mut self.ciphersuites, read_ciphersuites),
            _ => (&mut self.curves, read_curves),
        };
        let ListRead { mut names, unknown } = read(text);
        if which == "ciphers" {
            apply_extra_exclusions(text, &mut names);
        }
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
        fn of<T: Clone>(own: &Option<T>, default: &Option<T>) -> Option<T> {
            own.as_ref().or(default.as_ref()).cloned()
        }
        Lists {
            ciphers: of(&self.ciphers, &defaults.ciphers),
            ciphersuites: of(&self.ciphersuites, &defaults.ciphersuites),
            curves: of(&self.curves, &defaults.curves),
            sigalgs: of(&self.sigalgs, &defaults.sigalgs),
            client_sigalgs: of(&self.client_sigalgs, &defaults.client_sigalgs),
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

    pub(crate) fn sigalgs(&self) -> Vec<String> {
        self.sigalgs.clone().unwrap_or_default()
    }

    pub(crate) fn client_sigalgs(&self) -> Vec<String> {
        self.client_sigalgs.clone().unwrap_or_default()
    }
}

/// Filters OpenSSL TLS 1.2 `!`/`-` property exclusions (`SHA256`, `SHA384`, `GCM`, `POLY1305`,
/// `AEAD`) that apply to rustls's TLS 1.2 suites when not already excluded by `read_ciphers`.
fn apply_extra_exclusions(text: &str, names: &mut Vec<&'static str>) {
    for word in text.split([':', ',', ' ', ';']).filter(|w| !w.is_empty()) {
        let Some(what) = word.strip_prefix('!').or_else(|| word.strip_prefix('-')) else { continue };
        let parts: Vec<&str> = what.split('+').collect();
        if !parts.iter().any(|p| matches!(*p, "SHA256" | "SHA384" | "GCM" | "POLY1305" | "AEAD")) {
            continue;
        }
        names.retain(|suite| !parts.iter().all(|p| suite_matches_prop(suite, p)));
    }
}

fn suite_matches_prop(suite: &str, prop: &str) -> bool {
    match prop {
        "ALL" | "DEFAULT" | "HIGH" | "TLSv1.2" | "ECDHE" | "EECDH" | "kECDHE" | "kEECDH" | "AEAD" => true,
        "ECDSA" | "aECDSA" => suite.contains("_ECDSA_"),
        "aRSA" => suite.contains("_RSA_"),
        "AES" | "AESGCM" => suite.contains("_AES_"),
        "AES128" => suite.contains("_AES_128_"),
        "AES256" => suite.contains("_AES_256_"),
        "CHACHA20" => suite.contains("_CHACHA20_"),
        "GCM" => suite.contains("_GCM_"),
        "POLY1305" => suite.contains("_POLY1305_"),
        "SHA256" => suite.ends_with("_SHA256"),
        "SHA384" => suite.ends_with("_SHA384"),
        _ => false,
    }
}

