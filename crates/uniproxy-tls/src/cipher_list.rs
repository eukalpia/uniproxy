//! The lists `ciphers`, `ciphersuites` and `curves` as the operator writes them: OpenSSL words for
//! the suites, HAProxy names for the curves. A list only takes away: what it does not name is not
//! spoken, so a name that this build lacks is reported as unknown and dropped by the caller, and a
//! list with nothing left is an error there.

use crate::params::{TlsVersion, curve_canonical_name, suite_iana_name, suite_version, suites_of_version};

/// What a list names of what there is, and its words that name nothing here.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListRead {
    pub names: Vec<&'static str>,
    pub unknown: Vec<String>,
}

/// `ciphers`: the TLS 1.2 suites, read as OpenSSL reads them.
pub fn read_ciphers(text: &str) -> ListRead {
    ciphers(text)
}

/// `ciphersuites`: the TLS 1.3 suites, by their IANA names or the OpenSSL ones.
pub fn read_ciphersuites(text: &str) -> ListRead {
    read_named(text, |name| suite_of(name, TlsVersion::Tls13))
}

/// `curves`: the groups for ECDHE, `:`-separated.
pub fn read_curves(text: &str) -> ListRead {
    read_named(text, curve_canonical_name)
}

fn read_named(text: &str, find: impl Fn(&str) -> Option<&'static str>) -> ListRead {
    let mut read = ListRead::default();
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
fn ciphers(text: &str) -> ListRead {
    let all = suites_of_version(TlsVersion::Tls12);
    let mut read = ListRead::default();
    let mut banned: Vec<&str> = Vec::new();
    for word in text.split([':', ',', ' ', ';']).filter(|w| !w.is_empty()) {
        // `@STRENGTH`, `@SECLEVEL=2`: all the suites here are above any level.
        if word.starts_with('@') {
            continue;
        }
        let (how, what) = match word.split_at_checked(1) {
            Some((how @ ("!" | "-" | "+"), what)) => (how, what),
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
/// `SHA256` and `SHA384` are not among the words: to OpenSSL they are the MAC of the data, which these
/// suites do not have, whatever their names end in. `!SHA256` takes none of them away.
fn is(suite: &str, word: &str) -> bool {
    match word {
        "ALL" | "DEFAULT" | "HIGH" | "TLSv1.2" | "ECDH" | "ECDHE" | "EECDH" | "kECDHE" | "kEECDH" => true,
        "ECDSA" | "aECDSA" => suite.contains("_ECDSA_"),
        "aRSA" => suite.contains("_RSA_"),
        "AES" | "AESGCM" | "FIPS" => suite.contains("_AES_"),
        "AES128" => suite.contains("_AES_128_"),
        "AES256" => suite.contains("_AES_256_"),
        "CHACHA20" => suite.contains("_CHACHA20_"),
        name => suite_iana_name(name) == Some(suite),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_word_in_any_alphabet_is_only_unknown() {
        for read in [read_ciphers("шифр:HIGH:!é"), read_ciphersuites("é"), read_curves("é:X25519")] {
            assert!(!read.unknown.is_empty(), "{read:?}");
        }
        assert!(!read_ciphers("шифр:HIGH").names.is_empty());
    }

    /// What `openssl ciphers -tls1_2 -s` of OpenSSL 4.1.1 leaves of our suites.
    #[test]
    fn words_mean_what_they_mean_to_openssl() {
        let count = |text: &str| read_ciphers(text).names.len();
        let all = suites_of_version(TlsVersion::Tls12).len();
        let aes = suites_of_version(TlsVersion::Tls12).iter().filter(|n| n.contains("_AES_")).count();
        assert!(all > aes && aes == 4);
        for word in ["ALL", "HIGH", "ECDH", "ECDHE", "EECDH", "kECDHE", "kEECDH", "TLSv1.2"] {
            assert_eq!(count(word), all, "{word}");
        }
        for word in ["AESGCM", "FIPS", "ECDH+AESGCM", "EECDH+AESGCM"] {
            assert_eq!(count(word), aes, "{word}");
        }
        for word in ["!SHA256", "!SHA384", "!SHA1", "!MD5", "!aNULL", "!eNULL", "!RSA", "!kRSA", "!DSS", "!3DES", "!CBC"] {
            assert_eq!(count(&format!("HIGH:{word}")), all, "{word}");
        }
        for word in ["SHA256", "SHA384", "RSA", "kRSA", "kECDH", "aECDH", "DHE", "AESCCM"] {
            assert_eq!(count(word), 0, "{word}");
        }
        assert_eq!(count("HIGH:!AESGCM"), all - aes);
        assert_eq!(count("HIGH:!ECDH"), 0);
        assert_eq!(count("EECDH+AES256:!SHA384"), aes / 2);
    }
}
