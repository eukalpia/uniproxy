//! The lists `ciphers`, `ciphersuites` and `curves` of a `bind` line, a `server` line and the
//! defaults of both.
//!
//! A list only takes away: what it does not name is not spoken. So a name that this build lacks is
//! dropped with a warning, and a list with nothing left is an error.

use super::Ctx;
use crate::lexer::Word;
use uniproxy_config::model::{TlsVersion, curve_canonical_name, suite_iana_name, suite_version, suites_of_version};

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
        let (slot, read): (_, fn(&str) -> Read) = match which {
            "ciphers" => (&mut self.ciphers, ciphers),
            "ciphersuites" => (&mut self.ciphersuites, |text| named(text, |name| suite_of(name, TlsVersion::Tls13))),
            _ => (&mut self.curves, |text| named(text, curve_canonical_name)),
        };
        let Read { names, unknown } = read(text);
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

/// What a list names of what there is, and its words that name nothing here.
struct Read {
    names: Vec<&'static str>,
    unknown: Vec<String>,
}

fn named(text: &str, find: impl Fn(&str) -> Option<&'static str>) -> Read {
    let mut read = Read { names: Vec::new(), unknown: Vec::new() };
    for word in text.split(':').filter(|w| !w.is_empty()) {
        match find(word) {
            Some(name) if read.names.contains(&name) => {}
            Some(name) => read.names.push(name),
            None => read.unknown.push(word.to_owned()),
        }
    }
    read
}

fn suite_of(name: &str, version: TlsVersion) -> Option<&'static str> {
    suite_iana_name(name).filter(|_| suite_version(name) == Some(version))
}

/// A cipher list of OpenSSL (`man openssl-ciphers`): words that name suites or a property of them,
/// joined by `+` for those that have all; `!` before one takes its suites out for good, `-` takes
/// them out, `+` puts them last.
fn ciphers(text: &str) -> Read {
    let all = suites_of_version(TlsVersion::Tls12);
    let mut read = Read { names: Vec::new(), unknown: Vec::new() };
    let mut banned: Vec<&str> = Vec::new();
    for word in text.split([':', ',', ' ', ';']).filter(|w| !w.is_empty()) {
        // `@STRENGTH`, `@SECLEVEL=2`: all the suites here are above any level.
        if word.starts_with('@') {
            continue;
        }
        let (how, what) = match word.split_at(1) {
            (how @ ("!" | "-" | "+"), what) => (how, what),
            _ => ("", word),
        };
        let meant: Vec<&'static str> = all.iter().copied().filter(|suite| what.split('+').all(|w| is(suite, w))).collect();
        match how {
            "!" => {
                read.names.retain(|n| !meant.contains(n));
                banned.extend(meant);
            }
            "-" => read.names.retain(|n| !meant.contains(n)),
            "+" => {
                let (last, first) = read.names.iter().partition(|n| meant.contains(n));
                read.names = first;
                read.names.extend::<Vec<_>>(last);
            }
            _ if meant.is_empty() => read.unknown.push(word.to_owned()),
            _ => {
                let new: Vec<_> = meant.into_iter().filter(|n| !read.names.contains(n) && !banned.contains(n)).collect();
                read.names.extend(new);
            }
        }
    }
    read
}

/// Whether the TLS 1.2 suite with this IANA name is what the word of a cipher list names. All of
/// them have ECDHE for the keys, and AES in GCM or ChaCha20 for the data.
fn is(suite: &str, word: &str) -> bool {
    match word {
        "ALL" | "DEFAULT" | "HIGH" | "TLSv1.2" | "ECDHE" | "EECDH" | "kECDHE" | "kEECDH" => true,
        "ECDSA" | "aECDSA" => suite.contains("_ECDSA_"),
        "aRSA" => suite.contains("_RSA_"),
        "AES" | "AESGCM" => suite.contains("_AES_"),
        "AES128" => suite.contains("_AES_128_"),
        "AES256" => suite.contains("_AES_256_"),
        "CHACHA20" => suite.contains("_CHACHA20_"),
        name => suite_iana_name(name) == Some(suite),
    }
}
