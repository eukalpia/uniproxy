//! The DER of OCSP (RFC 6960) and of the certificates that it names: a reader that refuses what it
//! does not understand instead of guessing, the CertID of a certificate, and the request for it.
//! No I/O here; `ocsp` checks responses with this.
//!
//! Every function takes bytes from the network or from a file, so none of them indexes without a
//! check and none of them panics. A length that goes past its input is an error, as is a length
//! DER would not write.

use ring::digest;

pub(crate) const BOOLEAN: u8 = 0x01;
pub(crate) const INTEGER: u8 = 0x02;
pub(crate) const BIT_STRING: u8 = 0x03;
pub(crate) const OCTET_STRING: u8 = 0x04;
pub(crate) const NULL: u8 = 0x05;
pub(crate) const OID: u8 = 0x06;
pub(crate) const ENUMERATED: u8 = 0x0a;
pub(crate) const UTC_TIME: u8 = 0x17;
pub(crate) const GENERALIZED_TIME: u8 = 0x18;
pub(crate) const SEQUENCE: u8 = 0x30;

/// One element: its tag, its content, and the whole of it (tag, length and content).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Tlv<'a> {
    pub(crate) tag: u8,
    pub(crate) value: &'a [u8],
    pub(crate) raw: &'a [u8],
}

/// Reads the element at the start of `input` and moves `input` past it. None when it is cut
/// short, when its length is larger than the input, or when DER would write its length otherwise.
pub(crate) fn read<'a>(input: &mut &'a [u8]) -> Option<Tlv<'a>> {
    let all = *input;
    let (&tag, rest) = all.split_first()?;
    // High tag numbers: no structure read here uses one.
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (&first, mut rest) = rest.split_first()?;
    let len = if first < 0x80 {
        usize::from(first)
    } else {
        let n = usize::from(first & 0x7f);
        // Four bytes of length is more than any input this module reads.
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let (bytes, after) = rest.split_at(n);
        rest = after;
        if bytes[0] == 0 {
            return None;
        }
        let len = bytes.iter().fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
        if len < 0x80 {
            return None;
        }
        len
    };
    if len > rest.len() {
        return None;
    }
    let (value, after) = rest.split_at(len);
    *input = after;
    let raw = &all[..all.len() - after.len()];
    Some(Tlv { tag, value, raw })
}

/// Reads one element that must have `tag` and returns its content.
pub(crate) fn expect<'a>(input: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    let element = read(input)?;
    (element.tag == tag).then_some(element.value)
}

/// Reads one element with `tag` and fails unless it is all of `input`.
pub(crate) fn whole(input: &[u8], tag: u8) -> Option<&[u8]> {
    let mut rest = input;
    let value = expect(&mut rest, tag)?;
    rest.is_empty().then_some(value)
}

/// The elements of a sequence's content, each one read whole. None if any is malformed.
pub(crate) fn elements(mut input: &[u8]) -> Option<Vec<Tlv<'_>>> {
    let mut out = Vec::new();
    while !input.is_empty() {
        out.push(read(&mut input)?);
    }
    Some(out)
}

/// Encodes one element with a DER length.
pub(crate) fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(content);
    out
}

/// A time of a certificate or of a response: UTCTime or GeneralizedTime, in seconds since 1970.
/// Only the form RFC 5280 uses is read: `YYMMDDHHMMSSZ` and `YYYYMMDDHHMMSSZ`.
pub(crate) fn time(tag: u8, value: &[u8]) -> Option<i64> {
    let (year_digits, digits) = match (tag, value.len()) {
        (GENERALIZED_TIME, 15) => (4, &value[..14]),
        (UTC_TIME, 13) => (2, &value[..12]),
        _ => return None,
    };
    if value[value.len() - 1] != b'Z' || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let num = |a: usize, b: usize| digits[a..b].iter().fold(0i64, |n, &c| n * 10 + i64::from(c - b'0'));
    let (year, rest) = if year_digits == 4 {
        (num(0, 4), 4)
    } else {
        // RFC 5280: 50 to 99 is 19xx, 00 to 49 is 20xx.
        let yy = num(0, 2);
        (if yy >= 50 { 1900 + yy } else { 2000 + yy }, 2)
    };
    let field = |k: usize| num(rest + 2 * k, rest + 2 * k + 2);
    let (month, day, hour, min, sec) = (field(0), field(1), field(2), field(3), field(4));
    uniproxy_time::unix_secs(year, u32::try_from(month).ok()?, u32::try_from(day).ok()?, u32::try_from(hour).ok()?, u32::try_from(min).ok()?, u32::try_from(sec).ok()?)
}

/// The hash algorithms a CertID may name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hash {
    Sha1,
    Sha256,
}

impl Hash {
    /// The hash of an OID's content, as in a CertID.
    pub(crate) fn of_oid(oid: &[u8]) -> Option<Hash> {
        match oid {
            [0x2b, 0x0e, 0x03, 0x02, 0x1a] => Some(Hash::Sha1),
            [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01] => Some(Hash::Sha256),
            _ => None,
        }
    }

    fn oid(self) -> &'static [u8] {
        match self {
            Hash::Sha1 => &[0x2b, 0x0e, 0x03, 0x02, 0x1a],
            Hash::Sha256 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
        }
    }

    pub(crate) fn digest(self, data: &[u8]) -> Vec<u8> {
        let alg = match self {
            // Named for legacy use: CertID has no other hash that responders are sure to know.
            Hash::Sha1 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
            Hash::Sha256 => &digest::SHA256,
        };
        digest::digest(alg, data).as_ref().to_vec()
    }
}

/// What a certificate says that a response names it by: its signature, serial, names and key.
/// Every slice points into the certificate's DER.
#[derive(Debug)]
pub(crate) struct Cert<'a> {
    /// The whole TBSCertificate, which the issuer signs.
    pub(crate) tbs: &'a [u8],
    /// The whole AlgorithmIdentifier of the signature.
    pub(crate) sig_alg: &'a [u8],
    /// The signature, without the unused-bits byte.
    pub(crate) sig: &'a [u8],
    /// The serial number's content (an INTEGER without its tag and length).
    pub(crate) serial: &'a [u8],
    /// The issuer and subject names, each whole.
    pub(crate) issuer: &'a [u8],
    pub(crate) subject: &'a [u8],
    /// The public key bits, without the unused-bits byte.
    pub(crate) key: &'a [u8],
    /// The validity, as seconds since the epoch.
    pub(crate) not_before: i64,
    pub(crate) not_after: i64,
    /// The extensions as a sequence of Extension, or None when there are none.
    pub(crate) extensions: Option<&'a [u8]>,
}

impl<'a> Cert<'a> {
    /// The content of the extension with this OID (the bytes inside its OCTET STRING), if present.
    /// A second copy of the same extension makes the certificate invalid, so that is None too.
    pub(crate) fn extension(&self, oid: &[u8]) -> Option<&'a [u8]> {
        let mut found = None;
        for ext in elements(self.extensions?)? {
            if ext.tag != SEQUENCE {
                return None;
            }
            let mut body = ext.value;
            let id = expect(&mut body, OID)?;
            if id != oid {
                continue;
            }
            if found.is_some() {
                return None;
            }
            // An optional critical flag, then the value.
            if body.first() == Some(&BOOLEAN) {
                expect(&mut body, BOOLEAN)?;
            }
            let val = expect(&mut body, OCTET_STRING)?;
            if !body.is_empty() {
                return None;
            }
            found = Some(val);
        }
        found
    }
}

/// The first OCSP URI of the certificate's AuthorityInfoAccess (RFC 5280 4.2.2.1), where the
/// responder is. None when there is none, or when the extension does not read.
pub(crate) fn aia_ocsp_uri(cert: &Cert<'_>) -> Option<String> {
    const AIA: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01];
    const OCSP: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01];
    const URI: u8 = 0x86;
    let descriptions = whole(cert.extension(AIA)?, SEQUENCE)?;
    for description in elements(descriptions)? {
        if description.tag != SEQUENCE {
            return None;
        }
        let mut body = description.value;
        let method = expect(&mut body, OID)?;
        let location = read(&mut body)?;
        if !body.is_empty() {
            return None;
        }
        if method == OCSP && location.tag == URI {
            return String::from_utf8(location.value.to_vec()).ok();
        }
    }
    None
}

/// Reads a certificate. None when anything in it is not as RFC 5280 writes it, or when bytes
/// follow it.
pub(crate) fn cert(der: &[u8]) -> Option<Cert<'_>> {
    let body = whole(der, SEQUENCE)?;
    let mut rest = body;
    let tbs = read(&mut rest)?;
    if tbs.tag != SEQUENCE {
        return None;
    }
    let sig_alg = read(&mut rest)?;
    if sig_alg.tag != SEQUENCE {
        return None;
    }
    let sig = expect(&mut rest, BIT_STRING)?;
    if !rest.is_empty() || sig.first() != Some(&0) {
        return None;
    }
    let mut t = tbs.value;
    // The version, when present, is explicit [0].
    if t.first() == Some(&0xa0) {
        read(&mut t)?;
    }
    let serial = expect(&mut t, INTEGER)?;
    let inner_alg = read(&mut t)?;
    if inner_alg.tag != SEQUENCE || inner_alg.value != sig_alg.value {
        return None;
    }
    let issuer = read(&mut t)?;
    if issuer.tag != SEQUENCE {
        return None;
    }
    let mut validity = expect(&mut t, SEQUENCE)?;
    let before = read(&mut validity)?;
    let after = read(&mut validity)?;
    if !validity.is_empty() {
        return None;
    }
    let not_before = time(before.tag, before.value)?;
    let not_after = time(after.tag, after.value)?;
    let subject = read(&mut t)?;
    if subject.tag != SEQUENCE {
        return None;
    }
    let spki = expect(&mut t, SEQUENCE)?;
    let mut spki_rest = spki;
    expect(&mut spki_rest, SEQUENCE)?;
    let key = expect(&mut spki_rest, BIT_STRING)?;
    if !spki_rest.is_empty() || key.first() != Some(&0) {
        return None;
    }
    let mut extensions = None;
    while !t.is_empty() {
        let next = read(&mut t)?;
        match next.tag {
            // issuerUniqueID and subjectUniqueID: not used, but allowed.
            0x81 | 0x82 => {}
            0xa3 => {
                if extensions.is_some() {
                    return None;
                }
                extensions = Some(whole(next.value, SEQUENCE)?);
            }
            _ => return None,
        }
    }
    Some(Cert {
        tbs: tbs.raw,
        sig_alg: sig_alg.raw,
        sig: &sig[1..],
        serial,
        issuer: issuer.raw,
        subject: subject.raw,
        key: &key[1..],
        not_before,
        not_after,
        extensions,
    })
}

/// A CertID (RFC 6960 4.1.1): which certificate a response is about, by the hashes of its issuer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CertId {
    pub(crate) hash: Hash,
    pub(crate) name_hash: Vec<u8>,
    pub(crate) key_hash: Vec<u8>,
    pub(crate) serial: Vec<u8>,
}

impl CertId {
    /// The CertID of `leaf` as `issuer` issued it, with `hash`.
    pub(crate) fn of(leaf: &Cert<'_>, issuer: &Cert<'_>, hash: Hash) -> CertId {
        CertId {
            hash,
            name_hash: hash.digest(issuer.subject),
            key_hash: hash.digest(issuer.key),
            serial: leaf.serial.to_vec(),
        }
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let alg = [tlv(OID, self.hash.oid()), tlv(NULL, &[])].concat();
        let body = [
            tlv(SEQUENCE, &alg),
            tlv(OCTET_STRING, &self.name_hash),
            tlv(OCTET_STRING, &self.key_hash),
            tlv(INTEGER, &self.serial),
        ]
        .concat();
        tlv(SEQUENCE, &body)
    }
}

/// An OCSPRequest for one certificate, with SHA-1 as RFC 5019 asks clients to use. None when the
/// certificates do not read.
pub(crate) fn request(leaf_der: &[u8], issuer_der: &[u8]) -> Option<Vec<u8>> {
    let leaf = cert(leaf_der)?;
    let issuer = cert(issuer_der)?;
    let id = CertId::of(&leaf, &issuer, Hash::Sha1).encode();
    let request = tlv(SEQUENCE, &id);
    let request_list = tlv(SEQUENCE, &request);
    let tbs_request = tlv(SEQUENCE, &request_list);
    Some(tlv(SEQUENCE, &tbs_request))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_length_is_read_in_short_and_long_form_and_never_past_the_input() {
        let mut input: &[u8] = &[0x04, 0x02, 0xaa, 0xbb, 0xcc];
        let el = read(&mut input).unwrap();
        assert_eq!((el.tag, el.value, el.raw), (0x04, &[0xaa, 0xbb][..], &[0x04, 0x02, 0xaa, 0xbb][..]));
        assert_eq!(input, &[0xcc]);
        let long = tlv(OCTET_STRING, &[7u8; 300]);
        assert_eq!(&long[..4], &[0x04, 0x82, 0x01, 0x2c]);
        let mut back: &[u8] = &long;
        assert_eq!(read(&mut back).unwrap().value.len(), 300);
    }

    #[test]
    fn every_truncation_of_an_element_is_refused() {
        let good = tlv(SEQUENCE, &tlv(INTEGER, &[1, 2, 3]));
        for cut in 0..good.len() {
            let mut input = &good[..cut];
            assert!(read(&mut input).is_none(), "cut at {cut}");
        }
    }

    #[test]
    fn lengths_that_der_would_not_write_are_refused() {
        for bad in [
            &[0x04, 0x80][..],                 // indefinite length
            &[0x04, 0x81, 0x05, 1, 2, 3, 4, 5][..], // long form for a short length
            &[0x04, 0x82, 0x00, 0x05, 1, 2, 3, 4, 5][..], // leading zero in the length
            &[0x04, 0x85, 0, 0, 0, 0, 1][..],  // five length bytes
            &[0x1f, 0x01, 0x00][..],           // high tag number
            &[0x04, 0x05, 1, 2][..],           // length past the input
        ] {
            let mut input = bad;
            assert!(read(&mut input).is_none(), "{bad:x?}");
        }
    }

    #[test]
    fn times_are_read_in_both_forms_and_bad_ones_are_refused() {
        assert_eq!(time(GENERALIZED_TIME, b"19700101000000Z"), Some(0));
        assert_eq!(time(GENERALIZED_TIME, b"20000229120000Z"), Some(951_825_600));
        assert_eq!(time(UTC_TIME, b"700101000000Z"), Some(0));
        assert_eq!(time(UTC_TIME, b"490101000000Z"), time(GENERALIZED_TIME, b"20490101000000Z"));
        for bad in [&b"20010229000000Z"[..], b"20011301000000Z", b"20010101240000Z", b"2001010100000Z", b"2001010100000X", b"2001010100000\x00"] {
            assert_eq!(time(GENERALIZED_TIME, bad), None, "{bad:?}");
        }
        assert_eq!(time(UTC_TIME, b"000230000000Z"), None);
    }

    #[test]
    fn a_request_holds_the_cert_id_of_the_leaf() {
        let v = crate::ocsp_vectors::Pki::new();
        let req = request(&v.leaf, &v.issuer).unwrap();
        let id = CertId::of(&cert(&v.leaf).unwrap(), &cert(&v.issuer).unwrap(), Hash::Sha1).encode();
        // OCSPRequest, TBSRequest, requestList and Request: four SEQUENCE headers of two bytes each
        // around the CertID, which is then in the request as it is encoded.
        assert_eq!(req.len(), id.len() + 8);
        assert!(req.ends_with(&id), "the request ends with the CertID");
        let mut inner = &req[..];
        for _ in 0..3 {
            inner = whole(inner, SEQUENCE).unwrap();
        }
        assert_eq!(whole(inner, SEQUENCE).unwrap(), &id[..], "OCSPRequest > TBSRequest > requestList > Request");
    }

    #[test]
    fn a_certificate_with_bytes_after_it_is_refused() {
        let v = crate::ocsp_vectors::Pki::new();
        let leaf = v.leaf.clone();
        let mut more = leaf.clone();
        more.push(0);
        assert!(cert(&leaf).is_some());
        assert!(cert(&more).is_none());
        for cut in 0..leaf.len() {
            assert!(cert(&leaf[..cut]).is_none(), "cut at {cut}");
        }
    }

    #[test]
    fn malformed_extension_and_aia_tags_or_trailing_bytes_are_refused() {
        let mut v = crate::ocsp_vectors::Pki::new();
        let parsed = cert(&v.leaf).unwrap();
        assert!(aia_ocsp_uri(&parsed).is_some());

        // An AIA AccessDescription with trailing bytes after accessLocation must not parse.
        let method = tlv(OID, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01]);
        let loc = tlv(0x86, b"http://ocsp.test/");
        let junk = tlv(INTEGER, &[1]);
        let bad_desc = tlv(SEQUENCE, &[method.clone(), loc.clone(), junk.clone()].concat());
        let bad_aia_val = tlv(SEQUENCE, &bad_desc);
        let ext_oid = tlv(OID, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01]);
        let ext_ok = tlv(SEQUENCE, &[ext_oid.clone(), tlv(OCTET_STRING, &bad_aia_val)].concat());
        let fake = Cert {
            tbs: parsed.tbs,
            sig_alg: parsed.sig_alg,
            sig: parsed.sig,
            serial: parsed.serial,
            issuer: parsed.issuer,
            subject: parsed.subject,
            key: parsed.key,
            not_before: parsed.not_before,
            not_after: parsed.not_after,
            extensions: Some(&ext_ok),
        };
        assert_eq!(aia_ocsp_uri(&fake), None, "trailing bytes in AccessDescription must be rejected");

        // An Extension element with wrong outer tag (SET 0x31 instead of SEQUENCE 0x30) must be rejected.
        let good_desc = tlv(SEQUENCE, &[method, loc].concat());
        let good_aia_val = tlv(SEQUENCE, &good_desc);
        let wrong_tag_ext = tlv(0x31, &[ext_oid, tlv(OCTET_STRING, &good_aia_val)].concat());
        let fake_wrong_tag = Cert { extensions: Some(&wrong_tag_ext), ..fake };
        assert_eq!(aia_ocsp_uri(&fake_wrong_tag), None, "non-SEQUENCE Extension must be rejected");
        let _ = &mut v;
    }
}
