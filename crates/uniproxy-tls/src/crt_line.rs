//! The lines of a crt-list (configuration.txt 5.1 `crt-list`):
//! `<file> [<option> <value> ...] [[!]<sni filter> ...]`. The options are those of `ssl_crtlist_kws`
//! (`cfgparse-ssl.c`) that this build can do; the others are errors that name the option.

use rustls::SignatureScheme;

use crate::cipher_list::{ListRead, read_ciphers, read_ciphersuites, read_curves};
use crate::sigalgs::{read as read_sigalgs, schemes};
use crate::params::TlsVersion;

/// One line of a crt-list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// Counted from 1, for the messages.
    pub number: usize,
    /// The certificate file (a PEM chain), as the line writes it.
    pub file: String,
    pub own: CertWords,
    pub tls: LineTls,
    /// Empty: the line serves the names of the certificate itself.
    pub filters: Vec<Filter>,
}

/// What a line says of its certificate, wherever that is served. Lines for one file must agree.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CertWords {
    /// The key, when it is not in the file or beside it.
    pub key: Option<String>,
    /// `ocsp`: the file of the response, when it is not `<file>.ocsp`.
    pub ocsp: Option<String>,
    /// `issuer`: the PEM of the issuer, when the chain does not have it.
    pub issuer: Option<String>,
    pub ocsp_update: Option<bool>,
    /// `jwt on`: tokens may be checked with it.
    pub jwt: bool,
}

/// What a line changes for its clients. Lines with equal values share one TLS configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LineTls {
    /// `allow-0rtt`.
    pub early_data: bool,
    /// `alpn`: the protocols, in order. `no-alpn` gives an empty list.
    pub alpn: Option<Vec<String>>,
    pub verify: Verify,
    /// `ca-file`: the CA certificates that sign the client certificates. Required by `verify`.
    pub ca_file: Option<String>,
    /// `ca-verify-file`: more CAs for the chains, which the request does not name.
    pub ca_verify: Option<String>,
    /// `crl-file`.
    pub crl_file: Option<String>,
    /// `no-ca-names`: the request does not name the CAs.
    pub no_ca_names: bool,
    pub min_version: Option<TlsVersion>,
    pub max_version: Option<TlsVersion>,
    /// `ciphers`: the TLS 1.2 suites.
    pub ciphers: Option<Vec<String>>,
    /// `ciphersuites`: the TLS 1.3 suites.
    pub ciphersuites: Option<Vec<String>>,
    /// `curves`. `None`: the listener's.
    pub curves: Option<Vec<String>>,
    pub sigalgs: Option<Vec<SignatureScheme>>,
    pub client_sigalgs: Option<Vec<SignatureScheme>>,
}

impl LineTls {
    /// The suites of the line, TLS 1.3 first, as the policy wants them. `None` when neither list
    /// is set. A list that is not set is all the suites of its version, as in the importer.
    pub fn cipher_suites(&self) -> Option<Vec<String>> {
        if self.ciphers.is_none() && self.ciphersuites.is_none() {
            return None;
        }
        let all = |v| crate::params::suites_of_version(v).into_iter().map(str::to_owned).collect::<Vec<_>>();
        let tls13 = self.ciphersuites.clone().unwrap_or_else(|| all(TlsVersion::Tls13));
        let tls12 = self.ciphers.clone().unwrap_or_else(|| all(TlsVersion::Tls12));
        Some(tls13.into_iter().chain(tls12).collect())
    }
}

/// `verify`: whether a client certificate is asked for, and whether it is needed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Verify {
    /// The listener's way (no client certificate is asked for unless the listener asks).
    #[default]
    Default,
    None,
    Optional,
    Required,
}

/// A name in the SNI filters. `name` is lower case; `*` is the default certificate, `*.x` a
/// wildcard that covers one label above `x`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Filter {
    pub name: String,
    pub negated: bool,
}

/// A line that was read, and the notes on it (unknown cipher names that are dropped).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    pub lines: Vec<Line>,
    /// `(line number, text)`.
    pub notes: Vec<(usize, String)>,
}

/// `(line number, text)` of each error. The file is read whole; every bad line is reported.
pub type Errors = Vec<(usize, String)>;

/// Reads a whole crt-list. Empty lines and lines that begin with `#` are skipped.
pub fn parse(text: &str) -> Result<Parsed, Errors> {
    let mut parsed = Parsed { lines: Vec::new(), notes: Vec::new() };
    let mut errors = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let body = raw.trim();
        if body.is_empty() || body.starts_with('#') {
            continue;
        }
        let number = i + 1;
        match parse_line(number, body, &mut parsed.notes) {
            Ok(line) => parsed.lines.push(line),
            Err(msg) => errors.push((number, msg)),
        }
    }
    if errors.is_empty() { Ok(parsed) } else { Err(errors) }
}

fn parse_line(number: usize, body: &str, notes: &mut Vec<(usize, String)>) -> Result<Line, String> {
    let mut words: Vec<&str> = body.split_whitespace().collect();
    // HAProxy's tokenizer ends a word at `[`: `cert.pem[alpn h2]` is `cert.pem [alpn h2]`.
    let mut first = words[0];
    let mut tail = None;
    if let Some(at) = first.find('[') {
        tail = Some(&first[at..]);
        first = &first[..at];
    }
    if first.is_empty() || first.starts_with('!') || first == "*" {
        return Err(format!("строка начинается с \"{}\": сначала имя файла сертификата", words[0]));
    }
    words[0] = first;
    if let Some(tail) = tail {
        words.insert(1, tail);
    }
    let file = words[0];
    let mut rest = &words[1..];
    let mut line = Line { number, file: file.to_owned(), own: CertWords::default(), tls: LineTls::default(), filters: Vec::new() };
    if rest.first().is_some_and(|w| w.starts_with('[')) {
        let end = rest.iter().position(|w| w.ends_with(']')).ok_or("параметры в скобках не закрыты: нужна ']'")?;
        let mut options: Vec<&str> = rest[..=end].to_vec();
        // One bracket each side; `[[` is then a keyword that does not exist, and is refused.
        options[0] = options[0].strip_prefix('[').unwrap_or(options[0]);
        let last = options.len() - 1;
        options[last] = options[last].strip_suffix(']').unwrap_or(options[last]);
        options.retain(|w| !w.is_empty());
        read_options(&mut line, &options, notes)?;
        rest = &rest[end + 1..];
    }
    if rest.iter().any(|w| w.contains('[') || w.contains(']')) {
        return Err("скобки параметров только сразу после имени файла".into());
    }
    line.filters = filters(number, rest, notes)?;
    if let (Some(min), Some(max)) = (line.tls.min_version, line.tls.max_version)
        && min > max
    {
        return Err("ssl-min-ver больше ssl-max-ver".into());
    }
    Ok(line)
}

/// The options between the brackets, each keyword with its value.
fn read_options(line: &mut Line, words: &[&str], notes: &mut Vec<(usize, String)>) -> Result<(), String> {
    let mut i = 0;
    while i < words.len() {
        let kw = words[i];
        i += 1;
        let value = |i: &mut usize| -> Result<&str, String> {
            let v = words.get(*i).copied().ok_or(format!("параметр \"{kw}\" без значения"))?;
            *i += 1;
            Ok(v)
        };
        match kw {
            "key" => line.own.key = Some(value(&mut i)?.to_owned()),
            "ocsp" => line.own.ocsp = Some(value(&mut i)?.to_owned()),
            "issuer" => line.own.issuer = Some(value(&mut i)?.to_owned()),
            "ocsp-update" => line.own.ocsp_update = Some(on_off(kw, value(&mut i)?)?),
            "jwt" => line.own.jwt = on_off(kw, value(&mut i)?)?,
            "alpn" => {
                let mut protocols = Vec::new();
                for p in value(&mut i)?.split(',').filter(|p| !p.is_empty()) {
                    // (Whether the listener speaks it is asked where the listener is known.)
                    if p.len() > 255 {
                        return Err("alpn: имя протокола длиннее 255 байт".into());
                    }
                    protocols.push(p.to_owned());
                }
                line.tls.alpn = Some(protocols);
            }
            "no-alpn" => line.tls.alpn = Some(Vec::new()),
            "verify" => {
                line.tls.verify = match value(&mut i)? {
                    "none" => Verify::None,
                    "optional" => Verify::Optional,
                    "required" => Verify::Required,
                    other => return Err(format!("verify: \"{other}\" — нужно none, optional или required")),
                }
            }
            "ca-file" => line.tls.ca_file = Some(value(&mut i)?.to_owned()),
            "ca-verify-file" => line.tls.ca_verify = Some(value(&mut i)?.to_owned()),
            "crl-file" => line.tls.crl_file = Some(value(&mut i)?.to_owned()),
            "no-ca-names" => line.tls.no_ca_names = true,
            "ssl-min-ver" => line.tls.min_version = Some(version(value(&mut i)?)?),
            "ssl-max-ver" => line.tls.max_version = Some(version(value(&mut i)?)?),
            "ciphers" => {
                let read = read_ciphers(value(&mut i)?);
                line.tls.ciphers = Some(names_of(&read, "ciphers", notes, line.number)?);
            }
            "ciphersuites" => {
                let read = read_ciphersuites(value(&mut i)?);
                line.tls.ciphersuites = Some(names_of(&read, "ciphersuites", notes, line.number)?);
            }
            "curves" => {
                let read = read_curves(value(&mut i)?);
                let names = names_of(&read, "curves", notes, line.number)?;
                line.tls.curves = Some(names);
            }
            "sigalgs" | "client-sigalgs" => {
                let (names, skipped) = read_sigalgs(value(&mut i)?).map_err(|e| format!("{kw}: {e}"))?;
                if !skipped.is_empty() {
                    notes.push((line.number, format!("{kw}: UniProxy не поддерживает и пропускает {}", skipped.join(", "))));
                }
                let list = schemes(&names).map_err(|e| format!("{kw}: {e}"))?;
                *(if kw == "sigalgs" { &mut line.tls.sigalgs } else { &mut line.tls.client_sigalgs }) = Some(list);
            }
            "allow-0rtt" => line.tls.early_data = true,
            // The records are the same with and without it, and HAProxy goes on without it where the kernel has none.
            "ktls" => {
                if on_off(kw, value(&mut i)?)? {
                    notes.push((line.number, "ktls on: UniProxy шифрует сам, без ядра; для клиента разницы нет".into()));
                }
            }
            "ecdhe" => return Err(format!("ecdhe: одну кривую задаёт и curves: напишите curves {}", value(&mut i)?)),
            "npn" => return Err("npn: NPN отменён, вместо него alpn".into()),
            "sctl" => return Err("sctl не поддерживается: TLS-библиотека не умеет отдавать метки SCT расширением (метки внутри сертификата работают)".into()),
            "crt" => return Err("crt: файл сертификата назван в начале строки".into()),
            "acme" | "domains" | "ips" | "generate-dummy" | "keytype" | "bits" => {
                return Err(format!("параметр \"{kw}\" в crt-list не поддерживается: сертификат, который выдаёт ACME, описывают в tls.crt_store"));
            }
            other => return Err(format!("неизвестный параметр в скобках: \"{other}\"")),
        }
    }
    Ok(())
}

fn on_off(kw: &str, value: &str) -> Result<bool, String> {
    match value {
        "on" => Ok(true),
        "off" => Ok(false),
        other => Err(format!("{kw}: \"{other}\" — нужно on или off")),
    }
}

/// The names of a list; the words that this build lacks are a note, and nothing left is an error.
fn names_of(read: &ListRead, what: &str, notes: &mut Vec<(usize, String)>, number: usize) -> Result<Vec<String>, String> {
    if read.names.is_empty() {
        return Err(format!("{what}: не осталось ни одного поддерживаемого имени"));
    }
    if !read.unknown.is_empty() {
        notes.push((number, format!("{what}: UniProxy не поддерживает и пропускает {}", read.unknown.join(", "))));
    }
    Ok(read.names.iter().map(|n| (*n).to_owned()).collect())
}

fn version(text: &str) -> Result<TlsVersion, String> {
    match text {
        "TLSv1.2" => Ok(TlsVersion::Tls12),
        "TLSv1.3" => Ok(TlsVersion::Tls13),
        "TLSv1.0" | "TLSv1.1" => Err(format!("{text}: UniProxy не поддерживает TLS 1.0 и 1.1")),
        other => Err(format!("ssl-min-ver/ssl-max-ver: \"{other}\" — нужно TLSv1.2 или TLSv1.3")),
    }
}

/// The SNI filters of a line. A negative one needs a wildcard on the same line. `!*.x` does nothing,
/// as in HAProxy, and is a note; so is `!*`.
fn filters(number: usize, words: &[&str], notes: &mut Vec<(usize, String)>) -> Result<Vec<Filter>, String> {
    let mut out: Vec<Filter> = Vec::new();
    for word in words {
        let (negated, name) = match word.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, *word),
        };
        let name = name.to_ascii_lowercase();
        if name == "*" && !negated {
            out.push(Filter { name, negated: false });
            continue;
        }
        let valid = match name.strip_prefix("*.") {
            Some(rest) => !rest.is_empty() && host_chars(rest),
            None => host_chars(&name),
        };
        if negated && (name == "*" || name.starts_with("*.")) {
            notes.push((number, format!("SNI-фильтр \"{word}\" ничего не делает и пропущен")));
            continue;
        }
        if !valid {
            return Err(format!("SNI-фильтр \"{word}\": не имя хоста; звёздочка только первой меткой: *.example.com"));
        }
        out.push(Filter { name, negated });
    }
    let has_wildcard = out.iter().any(|f| !f.negated && f.name.starts_with("*."));
    if out.iter().any(|f| f.negated) && !has_wildcard {
        return Err("отрицательный SNI-фильтр (!имя) нужен вместе с подстановкой *.домен на той же строке".into());
    }
    Ok(out)
}

/// Letters, digits, `-`, `.` and `_`: what a host name can be made of.
fn host_chars(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(text: &str) -> Line {
        let mut parsed = parse(text).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(parsed.lines.len(), 1, "{text}");
        parsed.lines.remove(0)
    }

    fn errors(text: &str) -> Errors {
        parse(text).expect_err("an error")
    }

    #[test]
    fn a_line_is_a_file_options_and_filters() {
        let l = one("certS.pem [curves X25519:P-256 ciphers ECDHE-ECDSA-AES256-GCM-SHA384] secure.domain.tld");
        assert_eq!(l.file, "certS.pem");
        assert_eq!(l.number, 1);
        assert_eq!(l.tls.curves.as_deref(), Some(&["X25519".to_string(), "P-256".to_string()][..]));
        assert_eq!(l.tls.ciphers.as_ref().map(Vec::len), Some(1));
        assert_eq!(l.filters, [Filter { name: "secure.domain.tld".into(), negated: false }]);
    }

    #[test]
    fn comments_and_empty_lines_are_skipped_and_numbers_count_them() {
        let parsed = parse("# comment\n\n   \na.pem\n  # indented? not a comment: a path\n").unwrap();
        assert_eq!(parsed.lines.iter().map(|l| l.number).collect::<Vec<_>>(), [4]);
    }

    #[test]
    fn negative_filters_need_a_wildcard_on_their_line_and_a_star_is_a_default() {
        let l = one("certW.pem *.domain.tld !secure.domain.tld");
        assert_eq!(l.filters.len(), 2);
        assert!(l.filters[1].negated);
        assert_eq!(one("c.pem * *.x.test").filters.len(), 2);
        assert!(errors("c.pem !a.test\n").iter().any(|(n, m)| *n == 1 && m.contains("подстановкой")));
        assert_eq!(one("c.pem !*").filters, [], "a negative star is ignored");
        assert!(errors("c.pem a*.test\n").iter().any(|(_, m)| m.contains("первой меткой")));
    }

    #[test]
    fn options_are_read_with_their_values_and_unknown_ones_are_named() {
        let l = one("c.pem [alpn h2,http/1.1 verify required ca-file ca.pem crl-file crl.pem no-ca-names ssl-min-ver TLSv1.3 key k.pem]");
        assert_eq!(l.tls.alpn.as_deref(), Some(&["h2".to_string(), "http/1.1".to_string()][..]));
        assert_eq!(l.tls.verify, Verify::Required);
        assert_eq!(l.tls.ca_file.as_deref(), Some("ca.pem"));
        assert!(l.tls.no_ca_names);
        assert_eq!(l.tls.min_version, Some(TlsVersion::Tls13));
        assert_eq!(l.own.key.as_deref(), Some("k.pem"));
        assert_eq!(one("c.pem [no-alpn]").tls.alpn, Some(Vec::new()));

        let e = errors("c.pem [frobnicate 1]\n");
        assert!(e[0].1.contains("frobnicate"), "{e:?}");
        let e = errors("c.pem [verify maybe]\n");
        assert!(e[0].1.contains("maybe"), "{e:?}");
        let e = errors("c.pem [alpn]\n");
        assert!(e[0].1.contains("без значения"), "{e:?}");
        let e = errors("c.pem [ssl-min-ver TLSv1.1]\n");
        assert!(e[0].1.contains("TLS 1.0"), "{e:?}");
        assert!(errors("c.pem [alpn h2\n").iter().any(|(_, m)| m.contains("скобк")));
    }

    #[test]
    fn options_not_done_yet_are_errors_and_every_bad_line_is_reported() {
        let e = errors("a.pem [sctl a.sctl]\nb.pem [verify none]\nc.pem [sigalgs RSA+PSS]\nd.pem [client-sigalgs ed25519]\n");
        assert_eq!(e.iter().map(|(n, _)| *n).collect::<Vec<_>>(), [1, 3]);
        assert!(e[0].1.contains("sctl") && e[1].1.contains("sigalgs") && e[1].1.contains("RSA+PSS"));
    }

    #[test]
    fn a_line_says_how_its_certificate_is_stapled_and_whether_it_is_for_tokens() {
        let parsed = parse("a.pem [key a.key ocsp a.der issuer ca.pem ocsp-update on jwt on ca-verify-file more.pem] a.test\nb.pem [ocsp-update off jwt off ktls off]\n").unwrap();
        let own = CertWords { key: Some("a.key".into()), ocsp: Some("a.der".into()), issuer: Some("ca.pem".into()), ocsp_update: Some(true), jwt: true };
        assert_eq!((&parsed.lines[0].own, parsed.lines[0].tls.ca_verify.as_deref()), (&own, Some("more.pem")));
        assert_eq!(parsed.lines[1].own, CertWords { ocsp_update: Some(false), ..CertWords::default() });
        assert!(parsed.notes.is_empty());
        assert_eq!(parse("a.pem [ktls on]\n").unwrap().notes.len(), 1);
        for (bad, says) in [("ocsp-update yes", "on или off"), ("jwt 1", "on или off"), ("ocsp", "без значения"), ("ecdhe secp384r1", "curves secp384r1"), ("npn h2", "alpn"), ("acme LE", "crt_store")] {
            let e = errors(&format!("a.pem [{bad}]\n"));
            assert!(e[0].1.contains(says), "{bad}: {e:?}");
        }
    }

    /// Brackets only right after the file; a filter is a host name, never a word of an option.
    #[test]
    fn brackets_only_after_the_file_and_filters_only_host_names() {
        let e = errors("a.pem x.test [alpn h2]\n");
        assert!(e[0].1.contains("сразу после имени файла"), "{e:?}");
        assert!(errors("a.pem [[alpn h2]\n").iter().any(|(_, m)| m.contains("[alpn")), "a double bracket is no keyword");
        assert!(errors("a.pem x.test]\n").iter().any(|(_, m)| m.contains("скобки")));
        assert!(errors("a.pem x/y.test\n").iter().any(|(_, m)| m.contains("не имя хоста")));
        assert!(errors("a.pem *x.test\n").iter().any(|(_, m)| m.contains("первой меткой")));
    }

    /// `!*.x` does nothing in HAProxy (ssl_sock.c): it is a note, and it does not make a wildcard.
    #[test]
    fn a_negated_wildcard_is_a_note_and_does_not_count_as_a_wildcard() {
        let p = parse("a.pem !*.a !b\n");
        assert!(p.is_err(), "!b needs a wildcard of its own");
        let p = parse("a.pem *.c !*.a x.c\n").unwrap();
        assert_eq!(p.lines[0].filters.len(), 2);
        assert!(p.notes.iter().any(|(n, m)| *n == 1 && m.contains("!*.a")));
        assert!(parse("a.pem !*.a !b.test *.c\n").is_ok());
    }

    /// `cert.pem[alpn h2]` is `cert.pem [alpn h2]`: the tokenizer of HAProxy ends a word at `[`.
    #[test]
    fn a_bracket_glued_to_the_file_is_an_option_list() {
        let l = one("cert.pem[alpn h2]");
        assert_eq!(l.file, "cert.pem");
        assert_eq!(l.tls.alpn, Some(vec!["h2".to_string()]));
        assert!(l.filters.is_empty());
        let l = one("cert.pem[alpn h2] x.test");
        assert_eq!(l.filters.len(), 1);
    }

    /// `alpn` takes any name, for a TCP listener has any; the versions are checked with each other.
    #[test]
    fn alpn_names_are_kept_and_the_versions_must_be_in_order() {
        assert_eq!(one("a.pem [alpn imap,pop3]").tls.alpn, Some(vec!["imap".to_string(), "pop3".to_string()]));
        assert!(errors(&format!("a.pem [alpn {}]\n", "x".repeat(256))).iter().any(|(_, m)| m.contains("255")));
        assert_eq!(one("a.pem [alpn http/1.1]").tls.alpn, Some(vec!["http/1.1".to_string()]));
        assert!(errors("a.pem [ssl-min-ver TLSv1.3 ssl-max-ver TLSv1.2]\n").iter().any(|(_, m)| m.contains("больше")));
    }

    #[test]
    fn a_signature_algorithm_that_rustls_has_not_is_a_note_while_others_are_left() {
        let p = parse("a.pem [sigalgs ECDSA+SHA512:ECDSA+SHA256]\n").unwrap();
        assert_eq!(p.lines[0].tls.sigalgs.as_deref(), Some(&[SignatureScheme::ECDSA_NISTP256_SHA256][..]));
        assert!(p.notes.iter().any(|(n, m)| *n == 1 && m.contains("ECDSA+SHA512")), "{:?}", p.notes);
        assert!(!errors("a.pem [sigalgs ECDSA+SHA512]\n").is_empty() && !errors("a.pem [sigalgs ECDSA+SHA256:NOPE]\n").is_empty());
    }

    #[test]
    fn ciphers_and_ciphersuites_are_both_kept_and_unknown_words_are_notes() {
        let p = parse("a.pem [ciphers ECDHE-RSA-AES128-GCM-SHA256:DHE+AESGCM]\n").unwrap();
        assert!(p.notes.iter().any(|(n, m)| *n == 1 && m.contains("DHE+AESGCM")), "{:?}", p.notes);
        let l = &p.lines[0];
        assert_eq!(l.tls.ciphers.as_ref().map(Vec::len), Some(1));
        let suites = l.tls.cipher_suites().unwrap();
        assert_eq!(suites.len(), 1 + crate::params::suites_of_version(TlsVersion::Tls13).len(), "TLS 1.3 is all, then the one");
        assert!(one("a.pem").tls.cipher_suites().is_none());
        assert!(errors("a.pem [ciphers AES128:!ALL]\n").iter().any(|(_, m)| m.contains("не осталось")));
    }
}
