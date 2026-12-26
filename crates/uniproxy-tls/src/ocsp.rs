//! Checks an OCSP response for one certificate, as HAProxy's `ssl_sock_load_ocsp_response` does
//! and more strictly: the response must be successful, hold exactly one status for the certificate
//! and its issuer, say "good", be signed by the issuer or by a responder that the issuer signed
//! for OCSP, and be current. Only then may it be stapled. Input comes from files and from the
//! network: every failure is a [`Refusal`], never a panic and never "good".

use rustls::pki_types::{CertificateDer, SignatureVerificationAlgorithm};

use crate::ocsp_der::{self as der, BIT_STRING, CertId, Cert, ENUMERATED, GENERALIZED_TIME, Hash, OCTET_STRING, OID, SEQUENCE};

/// HAProxy's OCSP_MAX_RESPONSE_TIME_SKEW: a response is current until this long before its
/// nextUpdate, and its thisUpdate may be this far in the future.
pub(crate) const SKEW: i64 = 300;

/// id-pkix-ocsp-basic.
const BASIC: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];
/// id-kp-OCSPSigning.
const OCSP_SIGNING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09];
/// id-ce-extKeyUsage.
const EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];

/// Why a response may not be stapled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// Not an OCSP response, or one that does not follow RFC 6960 in some part.
    Malformed,
    /// The responder says it could not answer (`responseStatus` other than successful).
    Status(u8),
    /// The response type is not id-pkix-ocsp-basic.
    NotBasic,
    /// Not exactly one single response.
    Responses,
    /// The CertID is not the certificate's, or does not match its issuer.
    WrongCertId,
    /// Revoked, or the responder does not know the certificate.
    NotGood,
    NoNextUpdate,
    /// thisUpdate is later than now plus the skew.
    NotYetValid,
    /// nextUpdate minus the skew has passed.
    Expired,
    /// The responder is not the issuer, and no certificate of its that the issuer signed for OCSP.
    Responder,
    /// The signature is not the issuer's, or the responder's.
    Signature,
    /// The certificate's chain has no issuer after it, so there is nothing to check against.
    NoIssuer,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Refusal::Malformed => "the response is malformed",
            Refusal::Status(_) => "the OCSP responder did not give a response",
            Refusal::NotBasic => "the response is not a basic one",
            Refusal::Responses => "the response does not hold exactly one answer",
            Refusal::WrongCertId => "the response is for another certificate or issuer",
            Refusal::NotGood => "the certificate is not good: revoked or unknown",
            Refusal::NoNextUpdate => "the response has no nextUpdate",
            Refusal::NotYetValid => "the response is not yet valid",
            Refusal::Expired => "the response has expired",
            Refusal::Responder => "the responder is not the issuer or a responder it signed for OCSP",
            Refusal::Signature => "the signature is not the issuer's or the responder's",
            Refusal::NoIssuer => "the certificate has no issuer in its chain",
        })
    }
}

/// A response that may be stapled: good, and current until `expires`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Good {
    pub(crate) this_update: i64,
    /// nextUpdate, as the responder gave it.
    pub(crate) next_update: i64,
}

impl Good {
    /// The last second at which it may be stapled.
    pub(crate) fn expires(&self) -> i64 {
        self.next_update - SKEW
    }
}

/// What the issuer says of a certificate, whether it is current or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Word {
    /// [`Word::GOOD`], [`Word::REVOKED`], or that the responder does not know the certificate.
    pub(crate) status: u8,
    this_update: i64,
    next_update: Option<i64>,
}

impl Word {
    pub(crate) const GOOD: u8 = 0;
    pub(crate) const REVOKED: u8 = 1;

    /// Until when it may be believed, if it may at `now` (seconds since the epoch).
    pub(crate) fn current(&self, now: i64) -> Result<Good, Refusal> {
        let next = self.next_update.ok_or(Refusal::NoNextUpdate)?;
        if self.this_update > now.saturating_add(SKEW) {
            return Err(Refusal::NotYetValid);
        }
        if next < self.this_update {
            return Err(Refusal::Malformed);
        }
        let good = Good { this_update: self.this_update, next_update: next };
        if good.expires() < now {
            return Err(Refusal::Expired);
        }
        Ok(good)
    }
}

/// Checks `resp` for the certificate `leaf`, issued by `issuer`, at time `now` (seconds since the
/// epoch). The DER of both certificates is trusted only as far as they are the issuer's.
pub(crate) fn check(resp: &[u8], leaf: &[u8], issuer: &[u8], now: i64) -> Result<Good, Refusal> {
    let word = word(resp, leaf, issuer, now)?;
    if word.status != Word::GOOD {
        return Err(Refusal::NotGood);
    }
    word.current(now)
}

/// What `resp` says of `leaf`, once it is known that `issuer`, or a responder of its
/// that is valid at `now`, says it.
pub(crate) fn word(resp: &[u8], leaf: &[u8], issuer: &[u8], now: i64) -> Result<Word, Refusal> {
    let leaf_cert = der::cert(leaf).ok_or(Refusal::Malformed)?;
    let issuer_cert = der::cert(issuer).ok_or(Refusal::Malformed)?;
    let parts = Parts::read(resp)?;
    let signer = signer_of(&parts, issuer, &issuer_cert, now)?;
    let signed = verify(signer, parts.sig_alg, parts.tbs, parts.sig);
    if !signed {
        return Err(Refusal::Signature);
    }
    let hash = Hash::of_oid(parts.cert_id.hash_oid).ok_or(Refusal::WrongCertId)?;
    let expected = CertId::of(&leaf_cert, &issuer_cert, hash);
    if expected.name_hash != parts.cert_id.name_hash || expected.key_hash != parts.cert_id.key_hash || expected.serial != parts.cert_id.serial {
        return Err(Refusal::WrongCertId);
    }
    Ok(Word { status: parts.status, this_update: parts.this_update, next_update: parts.next_update })
}

/// The parts of a response that the checks need, each read from the DER.
pub(crate) struct Parts<'a> {
    /// The whole tbsResponseData, which the signer signed.
    tbs: &'a [u8],
    /// The whole AlgorithmIdentifier of the signature.
    sig_alg: &'a [u8],
    sig: &'a [u8],
    /// The responderID, as its tag and content: byName [1] or byKey [2].
    responder_by_name: bool,
    responder: &'a [u8],
    /// The certificates the response carries, each whole.
    pub(crate) certs: Vec<&'a [u8]>,
    cert_id: RawCertId<'a>,
    /// certStatus: 0 for good, 1 revoked, 2 unknown.
    pub(crate) status: u8,
    pub(crate) this_update: i64,
    pub(crate) next_update: Option<i64>,
}

struct RawCertId<'a> {
    hash_oid: &'a [u8],
    name_hash: Vec<u8>,
    key_hash: Vec<u8>,
    serial: Vec<u8>,
}

impl<'a> Parts<'a> {
    pub(crate) fn read(resp: &'a [u8]) -> Result<Parts<'a>, Refusal> {
        let bad = || Refusal::Malformed;
        let body = der::whole(resp, SEQUENCE).ok_or_else(bad)?;
        let mut rest = body;
        let status = der::expect(&mut rest, ENUMERATED).ok_or_else(bad)?;
        let [status] = status else { return Err(bad()) };
        if *status != 0 {
            if !rest.is_empty() {
                return Err(bad());
            }
            return Err(Refusal::Status(*status));
        }
        let wrapper = der::expect(&mut rest, 0xa0).ok_or_else(bad)?;
        if !rest.is_empty() {
            return Err(bad());
        }
        let pair = der::whole(wrapper, SEQUENCE).ok_or_else(bad)?;
        let mut p = pair;
        let oid = der::expect(&mut p, OID).ok_or_else(bad)?;
        if oid != BASIC {
            return Err(Refusal::NotBasic);
        }
        let basic_der = der::expect(&mut p, OCTET_STRING).ok_or_else(bad)?;
        if !p.is_empty() {
            return Err(bad());
        }
        let basic = der::whole(basic_der, SEQUENCE).ok_or_else(bad)?;
        Self::read_basic(basic)
    }

    fn read_basic(basic: &'a [u8]) -> Result<Parts<'a>, Refusal> {
        let bad = || Refusal::Malformed;
        let mut b = basic;
        let tbs = der::read(&mut b).ok_or_else(bad)?;
        if tbs.tag != SEQUENCE {
            return Err(bad());
        }
        let sig_alg = der::read(&mut b).ok_or_else(bad)?;
        if sig_alg.tag != SEQUENCE {
            return Err(bad());
        }
        let sig = der::expect(&mut b, BIT_STRING).ok_or_else(bad)?;
        let (&unused, sig) = sig.split_first().ok_or_else(bad)?;
        if unused != 0 {
            return Err(bad());
        }
        let mut certs = Vec::new();
        if b.first() == Some(&0xa0) {
            let wrapped = der::expect(&mut b, 0xa0).ok_or_else(bad)?;
            let list = der::whole(wrapped, SEQUENCE).ok_or_else(bad)?;
            certs = der::elements(list).ok_or_else(bad)?.into_iter().map(|c| c.raw).collect();
        }
        if !b.is_empty() {
            return Err(bad());
        }
        let mut t = tbs.value;
        if t.first() == Some(&0xa0) {
            der::read(&mut t).ok_or_else(bad)?;
        }
        let responder = der::read(&mut t).ok_or_else(bad)?;
        // byName wraps the Name; byKey wraps the OCTET STRING of the key hash.
        let (responder_by_name, responder) = match responder.tag {
            0xa1 => (true, responder.value),
            0xa2 => (false, der::whole(responder.value, OCTET_STRING).ok_or_else(bad)?),
            _ => return Err(bad()),
        };
        let produced = der::read(&mut t).ok_or_else(bad)?;
        if produced.tag != GENERALIZED_TIME {
            return Err(bad());
        }
        let responses = der::expect(&mut t, SEQUENCE).ok_or_else(bad)?;
        if t.first() == Some(&0xa1) {
            der::read(&mut t).ok_or_else(bad)?;
        }
        if !t.is_empty() {
            return Err(bad());
        }
        let singles = der::elements(responses).ok_or_else(bad)?;
        let [single] = singles.as_slice() else { return Err(Refusal::Responses) };
        if single.tag != SEQUENCE {
            return Err(bad());
        }
        let (cert_id, status, this_update, next_update) = read_single(single.value)?;
        Ok(Parts {
            tbs: tbs.raw,
            sig_alg: sig_alg.raw,
            sig,
            responder_by_name,
            responder,
            certs,
            cert_id,
            status,
            this_update,
            next_update,
        })
    }
}

/// A SingleResponse: the CertID, the status, and the times.
fn read_single(single: &[u8]) -> Result<(RawCertId<'_>, u8, i64, Option<i64>), Refusal> {
    let bad = || Refusal::Malformed;
    let mut s = single;
    let id = der::expect(&mut s, SEQUENCE).ok_or_else(bad)?;
    let mut id_rest = id;
    let alg = der::expect(&mut id_rest, SEQUENCE).ok_or_else(bad)?;
    let mut alg_rest = alg;
    let hash_oid = der::expect(&mut alg_rest, OID).ok_or_else(bad)?;
    let name_hash = der::expect(&mut id_rest, OCTET_STRING).ok_or_else(bad)?.to_vec();
    let key_hash = der::expect(&mut id_rest, OCTET_STRING).ok_or_else(bad)?.to_vec();
    let serial = der::expect(&mut id_rest, der::INTEGER).ok_or_else(bad)?.to_vec();
    if !id_rest.is_empty() || serial.is_empty() {
        return Err(bad());
    }
    let cert_id = RawCertId { hash_oid, name_hash, key_hash, serial };

    let status = der::read(&mut s).ok_or_else(bad)?;
    let status = match (status.tag, status.value) {
        (0x80, []) => 0,
        (0xa1, _) => 1,
        (0x82, []) => 2,
        _ => return Err(bad()),
    };
    let this = der::read(&mut s).ok_or_else(bad)?;
    if this.tag != GENERALIZED_TIME {
        return Err(bad());
    }
    let this_update = der::time(this.tag, this.value).ok_or_else(bad)?;
    let mut next_update = None;
    if s.first() == Some(&0xa0) {
        let wrapped = der::expect(&mut s, 0xa0).ok_or_else(bad)?;
        let next = der::whole(wrapped, GENERALIZED_TIME).ok_or_else(bad)?;
        let next = der::time(GENERALIZED_TIME, next).ok_or_else(bad)?;
        if next < this_update {
            return Err(bad());
        }
        next_update = Some(next);
    }
    if s.first() == Some(&0xa1) {
        der::read(&mut s).ok_or_else(bad)?;
    }
    if !s.is_empty() {
        return Err(bad());
    }
    Ok((cert_id, status, this_update, next_update))
}

/// Who signed the response: the issuer itself, or a responder certificate that the issuer signed
/// for OCSP and that is named by the responderID.
fn signer_of<'a>(parts: &Parts<'a>, issuer_der: &'a [u8], issuer: &Cert<'_>, now: i64) -> Result<&'a [u8], Refusal> {
    let names_issuer = if parts.responder_by_name {
        parts.responder == issuer.subject
    } else {
        parts.responder == &Hash::Sha1.digest(issuer.key)[..]
    };
    if names_issuer {
        return Ok(issuer_der);
    }
    let mut matching = parts.certs.iter().copied().filter(|c| match der::cert(c) {
        Some(r) if parts.responder_by_name => r.subject == parts.responder,
        Some(r) => Hash::Sha1.digest(r.key) == parts.responder,
        None => false,
    });
    let responder = matching.next().ok_or(Refusal::Responder)?;
    if matching.next().is_some() {
        return Err(Refusal::Responder);
    }
    let r = der::cert(responder).ok_or(Refusal::Responder)?;
    if r.issuer != issuer.subject || !verify(issuer_der, r.sig_alg, r.tbs, r.sig) {
        return Err(Refusal::Responder);
    }
    if !authorized_for_ocsp(&r, now) {
        return Err(Refusal::Responder);
    }
    Ok(responder)
}

/// Whether the responder certificate is valid at `now` and has extendedKeyUsage with
/// id-kp-OCSPSigning.
fn authorized_for_ocsp(r: &Cert<'_>, now: i64) -> bool {
    if now < r.not_before || now > r.not_after {
        return false;
    }
    let Some(eku) = r.extension(EXT_KEY_USAGE) else { return false };
    let Some(purposes) = der::whole(eku, SEQUENCE).and_then(der::elements) else { return false };
    purposes.iter().any(|p| p.tag == OID && p.value == OCSP_SIGNING)
}

/// Verifies `sig` over `msg` with the key of `signer` (a DER certificate), using the algorithm
/// named by `alg` (a whole AlgorithmIdentifier). The algorithms are those webpki accepts.
pub(crate) fn verify(signer: &[u8], alg: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    // webpki names an algorithm by the content of its AlgorithmIdentifier, without the SEQUENCE.
    let Some(alg) = der::whole(alg, SEQUENCE) else { return false };
    let der = CertificateDer::from(signer);
    let Ok(ee) = webpki::EndEntityCert::try_from(&der) else { return false };
    webpki::ALL_VERIFICATION_ALGS
        .iter()
        .filter(|a| a.signature_alg_id().as_ref() == alg)
        .any(|a: &&dyn SignatureVerificationAlgorithm| ee.verify_signature(*a, msg, sig).is_ok())
}

#[cfg(test)]
mod tests;
