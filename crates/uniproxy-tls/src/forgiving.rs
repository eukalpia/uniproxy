//! `crt-ignore-err`, `ca-ignore-err`: whether a client's certificate that was refused may pass nevertheless.
//!
//! The verifier tells one error, and not in which certificate. So the chain is gone through here again, as OpenSSL does
//! it: every error with its place. Each has to be among those that are ignored at that place. Then the verifier
//! has to take the chain when it is asked again without looking at just these: whatever else is wrong with it still keeps
//! the client out. Only `all` for the client's certificate and for those above it together lets pass what
//! has no explanation here.
//!
//! That the client holds the key of its certificate is another question, which nothing here answers: rustls
//! checks the signature of the handshake after this, and refuses a client whose signature is not good.

use std::cell::Cell;
use std::sync::Arc;
use std::time::Duration;

use rustls::RootCertStore;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, TrustAnchor, UnixTime};
use webpki::{
    CertRevocationList, EndEntityCert, ExpirationPolicy, ExtendedKeyUsageValidator, KeyPurposeIdIter, KeyUsage, OwnedCertRevocationList,
    RevocationOptionsBuilder,
};

use crate::error::Error;
use crate::faults::{self, Faults, Ignored};
use crate::ocsp;
use crate::ocsp_der::{self as der, BIT_STRING, SEQUENCE};
use crate::tickets::Shown;

/// More certificates one above the other are not followed. (The verifier takes fewer.)
const MOST_IN_CHAIN: usize = 10;
/// Signatures that are checked for one client. (Its certificates may all have the same name.)
const MOST_SIGNATURES: u32 = 32;

/// A revocation list.
struct List {
    parsed: CertRevocationList<'static>,
    der: CertificateRevocationListDer<'static>,
    /// The last second (Unix) in which it is current.
    until: u64,
}

pub(crate) struct Forgiving {
    ignored: Ignored,
    /// The CA certificates of the operator, and the same for the verifier.
    trusted: Vec<CertificateDer<'static>>,
    anchors: Arc<RootCertStore>,
    /// `None`: nobody asks whether a certificate is revoked.
    lists: Option<Vec<List>>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl std::fmt::Debug for Forgiving {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Forgiving({:?})", self.ignored)
    }
}

/// One certificate of a chain.
struct Link<'a> {
    raw: &'a [u8],
    cert: der::Cert<'a>,
}

/// Where a chain ends.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Top {
    /// Below a CA that is trusted.
    Trusted,
    /// Nowhere, for this reason.
    Loose(u8),
}

impl Forgiving {
    pub fn new(
        ignored: Ignored,
        trusted: Vec<CertificateDer<'static>>,
        anchors: Arc<RootCertStore>,
        lists: Option<&[CertificateRevocationListDer<'static>]>,
        algorithms: WebPkiSupportedAlgorithms,
    ) -> Result<Forgiving, Error> {
        let list = |der: &CertificateRevocationListDer<'static>| {
            let parsed = OwnedCertRevocationList::from_der(der).map_err(|e| Error::Crl(format!("{e:?}")))?;
            let until = crate::crl_info::Terms::of(std::slice::from_ref(der)).earliest();
            Ok::<_, Error>(List { parsed: parsed.into(), der: der.clone(), until })
        };
        let lists = lists.map(|all| all.iter().map(list).collect::<Result<_, _>>()).transpose()?;
        Ok(Forgiving { ignored, trusted, anchors, lists, algorithms })
    }

    /// What is wrong with a chain that the verifier has refused, if all of it is ignored.
    pub fn pardon(&self, leaf: &CertificateDer<'_>, others: &[CertificateDer<'_>], now: UnixTime) -> Option<Shown> {
        let leaf = Link { raw: leaf, cert: der::cert(leaf)? };
        let everything = self.ignored.leaf == faults::CertErrors::ALL && self.ignored.ca == faults::CertErrors::ALL;
        let Some((path, top)) = self.chain(leaf, others) else {
            // (Nobody knows when it would be refused, so the session has no end but its own.)
            let faults = Faults::of(&[(0, faults::UNSPECIFIED)]);
            return everything.then_some(Shown { until: u64::MAX, faults });
        };
        let found = self.errors(&path, top, now);
        let is_ignored = |(depth, code): &(u8, u8)| if *depth == 0 { self.ignored.leaf.has(*code) } else { self.ignored.ca.has(*code) };
        if !everything && (found.is_empty() || !found.iter().all(is_ignored) || !self.is_good_but_for(&path, top, &found, now)) {
            return None;
        }
        let faults = Faults::of(if found.is_empty() { &[(0, faults::UNSPECIFIED)] } else { &found });
        Some(Shown { until: self.until(&path, now.as_secs()), faults })
    }

    /// The chain of `leaf`, as far as the certificates that the client has sent lead. `None`: it is not followed.
    fn chain<'a>(&self, leaf: Link<'a>, others: &'a [CertificateDer<'_>]) -> Option<(Vec<Link<'a>>, Top)> {
        let checked = Cell::new(0);
        let has_signed = |by: &[u8], cert: &der::Cert<'_>| {
            checked.set(checked.get() + 1);
            checked.get() <= MOST_SIGNATURES && ocsp::verify(by, cert.sig_alg, cert.tbs, cert.sig)
        };
        let others: Vec<Link<'a>> = others.iter().filter_map(|raw| Some(Link { raw, cert: der::cert(raw)? })).collect();
        let trusted: Vec<(&[u8], der::Cert<'_>)> = self.trusted.iter().filter_map(|raw| Some((&raw[..], der::cert(raw)?))).collect();
        let mut path = vec![leaf];
        let top = loop {
            let Link { raw, cert } = path.last()?;
            let is_named = |other: &der::Cert<'_>| other.subject == cert.issuer;
            if trusted.iter().any(|(raw, other)| is_named(other) && has_signed(raw, cert)) {
                break Top::Trusted;
            }
            if is_named(cert) && has_signed(raw, cert) {
                break Top::Loose(if path.len() == 1 { faults::SELF_SIGNED } else { faults::SELF_SIGNED_CA });
            }
            let is_new = |other: &Link<'_>| path.iter().all(|link| link.raw != other.raw);
            let next = others.iter().find(|other| is_named(&other.cert) && is_new(other) && has_signed(other.raw, cert));
            let Some(next) = next else {
                let a_namesake = trusted.iter().any(|(_, other)| is_named(other)) || others.iter().any(|other| is_named(&other.cert));
                break Top::Loose(if a_namesake { faults::BAD_SIGNATURE } else { faults::UNKNOWN_ISSUER });
            };
            path.push(Link { raw: next.raw, cert: der::cert(next.raw)? });
            if path.len() > MOST_IN_CHAIN {
                return None;
            }
        };
        (checked.get() <= MOST_SIGNATURES).then_some((path, top))
    }

    /// The errors of the chain, each with its depth, in the order of OpenSSL (`X509_verify_cert`).
    fn errors(&self, path: &[Link<'_>], top: Top, now: UnixTime) -> Vec<(u8, u8)> {
        let last = path.len() - 1;
        let depths = || path.iter().enumerate().map(|(depth, link)| (depth as u8, link)); // (no more than MOST_IN_CHAIN)
        let mut found = Vec::new();
        if let Top::Loose(why) = top {
            found.push((last as u8, why));
        }
        found.extend(depths().filter(|(_, link)| !is_for_clients(&link.cert)).map(|(depth, _)| (depth, faults::PURPOSE)));
        if let Some(lists) = &self.lists {
            for (depth, link) in depths() {
                let issuers = path.get(usize::from(depth) + 1).map(|above| above.raw);
                found.extend(self.revocation(link, issuers, top, lists, now).into_iter().flatten().map(|code| (depth, code)));
            }
        }
        if top == Top::Loose(faults::UNKNOWN_ISSUER) && last == 0 {
            found.push((0, faults::UNPROVEN));
        }
        let now = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
        // (The top one stands for the CA that is missing, so nobody asks for its time.)
        let is_asked = |depth: u8| last == 0 || usize::from(depth) < last || top != Top::Loose(faults::UNKNOWN_ISSUER);
        for (depth, Link { cert, .. }) in depths().rev().filter(|(depth, _)| is_asked(*depth)) {
            if cert.not_before > now {
                found.push((depth, faults::NOT_YET_VALID));
            }
            if cert.not_after < now {
                found.push((depth, faults::EXPIRED));
            }
        }
        found
    }

    /// What the lists say of one certificate. `above`: the one that has signed it, if the client has sent that.
    fn revocation(&self, link: &Link<'_>, above: Option<&[u8]>, top: Top, lists: &[List], now: UnixTime) -> [Option<u8>; 2] {
        let Link { raw, cert } = link;
        let Some(list) = lists.iter().find(|list| der::whole(cert.issuer, SEQUENCE) == Some(list.parsed.issuer())) else {
            return [Some(faults::NO_LIST), None];
        };
        let is_of = |issuer: &[u8]| {
            let parts = der::whole(&list.der, SEQUENCE).and_then(der::elements).unwrap_or_default();
            let [tbs, algorithm, signature] = parts.as_slice() else { return false };
            signature.tag == BIT_STRING && signature.value.first() == Some(&0) && ocsp::verify(issuer, algorithm.raw, tbs.raw, &signature.value[1..])
        };
        let is_signed = match (above, top) {
            (Some(issuer), _) => is_of(issuer),
            (None, Top::Trusted) => self.trusted.iter().any(|ca| der::cert(ca).is_some_and(|ca| ca.subject == cert.issuer) && is_of(ca)),
            (None, Top::Loose(_)) => is_of(raw), // it may be its own issuer
        };
        if !is_signed {
            return [Some(faults::LIST_BAD_SIGNATURE), None];
        }
        let is_revoked = !matches!(list.parsed.find_serial(cert.serial), Ok(None));
        [(now.as_secs() > list.until).then_some(faults::LIST_EXPIRED), is_revoked.then_some(faults::REVOKED)]
    }

    /// Whether the verifier takes the chain when it does not look at what was `found`.
    fn is_good_but_for(&self, path: &[Link<'_>], top: Top, found: &[(u8, u8)], now: UnixTime) -> bool {
        let has = |codes: &[u8]| found.iter().any(|(_, code)| codes.contains(code));
        let raw: Vec<CertificateDer<'_>> = path.iter().map(|link| CertificateDer::from(link.raw)).collect();
        let Ok(leaf) = EndEntityCert::try_from(&raw[0]) else { return false };
        let own_top;
        let (anchors, between): (&[TrustAnchor<'_>], _) = match top {
            Top::Trusted => (self.anchors.roots.as_slice(), &raw[1..]),
            // There is nobody above it who could have said what it is for.
            Top::Loose(_) if raw.len() == 1 => return true,
            Top::Loose(_) => {
                let above = &raw[raw.len() - 1];
                let Some(anchor) = webpki::anchor_from_trusted_cert(above).ok().filter(|_| is_ca(&path[path.len() - 1].cert)) else { return false };
                own_top = [anchor];
                (&own_top, &raw[1..raw.len() - 1])
            }
        };
        let (time, expiration) = if has(&[faults::EXPIRED, faults::NOT_YET_VALID]) {
            // A moment at which all of them were valid. (`errors` has looked at the time of the lists.)
            let latest = path.iter().map(|link| link.cert.not_before).max().unwrap_or(0);
            (UnixTime::since_unix_epoch(Duration::from_secs(u64::try_from(latest).unwrap_or(0))), ExpirationPolicy::Ignore)
        } else {
            (now, ExpirationPolicy::Enforce)
        };
        // (With an error in this, `errors` has looked at every one of the chain.)
        let is_asked = !has(&[faults::NO_LIST, faults::LIST_BAD_SIGNATURE, faults::LIST_EXPIRED, faults::REVOKED]);
        let lists: Vec<&CertRevocationList<'_>> = self.lists.iter().flatten().filter(|_| is_asked).map(|list| &list.parsed).collect();
        let revocation = RevocationOptionsBuilder::new(&lists).ok().map(|options| options.with_expiration_policy(expiration).build());
        let usage = Usage { any: has(&[faults::PURPOSE]) };
        leaf.verify_for_usage(self.algorithms.all, anchors, between, time, usage, revocation, None).is_ok()
    }

    /// The last second (Unix) in which the same would be found.
    fn until(&self, path: &[Link<'_>], now: u64) -> u64 {
        let of = |t: i64| u64::try_from(t).unwrap_or(0);
        let certs = path.iter().flat_map(|link| [of(link.cert.not_before).saturating_sub(1), of(link.cert.not_after)]);
        let lists = self.lists.iter().flatten().map(|list| list.until);
        certs.chain(lists).filter(|end| *end >= now).min().unwrap_or(u64::MAX)
    }
}

/// Whether a certificate may be shown by a client, or stand above one: it says so, or it says nothing of it.
fn is_for_clients(cert: &der::Cert<'_>) -> bool {
    const EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
    const CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
    let Some(usage) = cert.extension(EXTENDED_KEY_USAGE) else { return true };
    let purposes = der::whole(usage, SEQUENCE).and_then(der::elements).unwrap_or_default();
    purposes.iter().any(|purpose| purpose.tag == der::OID && purpose.value == CLIENT_AUTH)
}

/// `basicConstraints` with `CA:TRUE`.
fn is_ca(cert: &der::Cert<'_>) -> bool {
    const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
    let words = cert.extension(BASIC_CONSTRAINTS).and_then(|body| der::whole(body, SEQUENCE)).and_then(der::elements).unwrap_or_default();
    words.first().is_some_and(|word| word.tag == der::BOOLEAN && word.value == [0xff])
}

/// What a client's certificate has to be for.
struct Usage {
    any: bool,
}

impl ExtendedKeyUsageValidator for Usage {
    fn validate(&self, purposes: KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        if self.any { Ok(()) } else { KeyUsage::client_auth().validate(purposes) }
    }
}
