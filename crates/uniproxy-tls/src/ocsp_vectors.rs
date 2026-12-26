//! Certificates and OCSP responses for the tests of `ocsp` and `ocsp_der`: made with rcgen, and
//! signed with ring, so that the tests check against DER that a real CA and responder would write.
//! Test code only.

use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};

use crate::ocsp_der::{self as der, BIT_STRING, CertId, GENERALIZED_TIME, Hash, OCTET_STRING, OID, SEQUENCE, tlv};

/// ecdsa-with-SHA256, without parameters.
const ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const BASIC: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];

/// A small PKI: a CA, a leaf it issued, and responders: one the CA signed for OCSP, one the CA
/// signed without that purpose, and one that nobody signed but itself.
pub(crate) struct Pki {
    pub(crate) issuer: Vec<u8>,
    pub(crate) leaf: Vec<u8>,
    /// Name -> (certificate DER, PKCS#8 key) for the signers of responses.
    signers: Vec<(&'static str, Vec<u8>, Vec<u8>)>,
}

/// What a response says and how it is signed: the name of its signer in [`Pki`].
#[derive(Clone)]
pub(crate) struct Opts {
    pub(crate) status: Status,
    pub(crate) this: &'static [u8],
    pub(crate) next: Option<&'static [u8]>,
    pub(crate) signer: &'static str,
    /// The responderID: by name, or by the hash of the key.
    pub(crate) by_name: bool,
    pub(crate) hash: Hash,
    /// A CertID to put in place of the right one.
    pub(crate) cert_id: Option<Vec<u8>>,
    /// Certificates the response carries, each whole.
    pub(crate) certs: Vec<Vec<u8>>,
    /// responseStatus; 0 is successful.
    pub(crate) response_status: u8,
    /// A second single response, for the same certificate.
    pub(crate) twice: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Status {
    Good,
    Revoked,
    Unknown,
}

impl Opts {
    /// A good response for the leaf, signed by the issuer, current from 2026-05-01 to 2026-07-01.
    pub(crate) fn good() -> Opts {
        Opts {
            status: Status::Good,
            this: b"20260501000000Z",
            next: Some(b"20260701000000Z"),
            signer: "issuer",
            by_name: true,
            hash: Hash::Sha1,
            cert_id: None,
            certs: Vec::new(),
            response_status: 0,
            twice: false,
        }
    }
}

/// AuthorityInfoAccess with one OCSP URI.
fn aia(url: &str) -> rcgen::CustomExtension {
    let method = tlv(OID, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01]);
    let location = tlv(0x86, url.as_bytes());
    let description = tlv(SEQUENCE, &[method, location].concat());
    rcgen::CustomExtension::from_oid_content(&[1, 3, 6, 1, 5, 5, 7, 1, 1], tlv(SEQUENCE, &description))
}

/// Parameters with a name of their own: rcgen gives every certificate the same name by default,
/// and a name is what a response matches a certificate by.
fn params(name: &str) -> CertificateParams {
    let mut p = CertificateParams::new(vec![name.to_string()]).unwrap();
    p.distinguished_name.push(DnType::CommonName, name);
    p
}

impl Pki {
    pub(crate) fn new() -> Pki {
        Pki::new_with_url("http://ocsp.test/ocsp")
    }

    /// A PKI whose leaf names `url` as its OCSP responder (AuthorityInfoAccess).
    pub(crate) fn new_with_url(url: &str) -> Pki {
        let issuer_key = KeyPair::generate().unwrap();
        let mut ca = params("issuer.test");
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_issuer = Issuer::new(ca.clone(), &issuer_key);
        let issuer = ca.self_signed(&issuer_key).unwrap();

        let leaf_key = KeyPair::generate().unwrap();
        let mut leaf_params = params("a.test");
        leaf_params.custom_extensions.push(aia(url));
        let leaf = leaf_params.signed_by(&leaf_key, &ca_issuer).unwrap();

        let mut signers = vec![("issuer", issuer.der().to_vec(), issuer_key.serialize_der())];
        signers.push(("leaf", leaf.der().to_vec(), leaf_key.serialize_der()));

        let key = KeyPair::generate().unwrap();
        let mut p = params("responder.test");
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::OcspSigning];
        let cert = p.signed_by(&key, &ca_issuer).unwrap();
        signers.push(("responder", cert.der().to_vec(), key.serialize_der()));

        let key = KeyPair::generate().unwrap();
        let cert = params("plain.test").signed_by(&key, &ca_issuer).unwrap();
        signers.push(("plain", cert.der().to_vec(), key.serialize_der()));

        let key = KeyPair::generate().unwrap();
        let mut p = params("rogue.test");
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::OcspSigning];
        let cert = p.self_signed(&key).unwrap();
        signers.push(("rogue", cert.der().to_vec(), key.serialize_der()));

        Pki { issuer: issuer.der().to_vec(), leaf: leaf.der().to_vec(), signers }
    }

    /// A minimal PKI from an existing issuer and leaf DER + PKCS#8 keys, for multi-level chain tests.
    pub(crate) fn from_parts(issuer: Vec<u8>, issuer_pkcs8: Vec<u8>, leaf: Vec<u8>, leaf_pkcs8: Vec<u8>) -> Pki {
        let signers = vec![("issuer", issuer.clone(), issuer_pkcs8), ("leaf", leaf.clone(), leaf_pkcs8)];
        Pki { issuer, leaf, signers }
    }

    /// The leaf with its key, as a certificate of the store: its chain is the leaf and, unless
    /// `alone`, the issuer after it.
    pub(crate) fn certified(&self, alone: bool) -> crate::cert::Certified {
        let (leaf, key) = self.signer("leaf");
        let mut chain = vec![rustls::pki_types::CertificateDer::from(leaf.to_vec())];
        if !alone {
            chain.push(rustls::pki_types::CertificateDer::from(self.issuer.clone()));
        }
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(key.to_vec()));
        let signing = rustls::crypto::ring::sign::any_supported_type(&key).unwrap();
        let key = std::sync::Arc::new(rustls::sign::CertifiedKey::new(chain, signing));
        crate::cert::Certified { key, names: vec!["a.test".to_string()], staple: None, issuer: None, ocsp_update: false }
    }

    /// The certificate and key of a named signer.
    pub(crate) fn signer(&self, name: &str) -> (&[u8], &[u8]) {
        let (_, cert, key) = self.signers.iter().find(|(n, _, _)| *n == name).unwrap();
        (cert, key)
    }

    fn sign(&self, name: &str, msg: &[u8]) -> Vec<u8> {
        let (_, pkcs8) = self.signer(name);
        let rng = SystemRandom::new();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, &rng).unwrap();
        key.sign(&rng, msg).unwrap().as_ref().to_vec()
    }
}

/// An OCSPResponse for the leaf of `pki`, as `o` says.
pub(crate) fn respond(pki: &Pki, o: &Opts) -> Vec<u8> {
    let leaf = der::cert(&pki.leaf).unwrap();
    let issuer = der::cert(&pki.issuer).unwrap();
    let cert_id = o.cert_id.clone().unwrap_or_else(|| CertId::of(&leaf, &issuer, o.hash).encode());
    let status = match o.status {
        Status::Good => tlv(0x80, &[]),
        Status::Revoked => tlv(0xa1, &tlv(GENERALIZED_TIME, b"20250101000000Z")),
        Status::Unknown => tlv(0x82, &[]),
    };
    let mut single = [cert_id, status, tlv(GENERALIZED_TIME, o.this)].concat();
    if let Some(next) = o.next {
        single.extend(tlv(0xa0, &tlv(GENERALIZED_TIME, next)));
    }
    let mut responses = tlv(SEQUENCE, &tlv(SEQUENCE, &single));
    if o.twice {
        responses = tlv(SEQUENCE, &[tlv(SEQUENCE, &single), tlv(SEQUENCE, &single)].concat());
    }

    let signer = der::cert(pki.signer(o.signer).0).unwrap();
    let responder_id = if o.by_name {
        tlv(0xa1, signer.subject)
    } else {
        tlv(0xa2, &tlv(OCTET_STRING, &Hash::Sha1.digest(signer.key)))
    };
    let tbs = tlv(SEQUENCE, &[responder_id, tlv(GENERALIZED_TIME, b"20260501000000Z"), responses].concat());

    let sig = pki.sign(o.signer, &tbs);
    let sig_alg = tlv(SEQUENCE, &tlv(OID, ECDSA_SHA256));
    let mut basic_body = [tbs, sig_alg, tlv(BIT_STRING, &[&[0u8][..], &sig].concat())].concat();
    if !o.certs.is_empty() {
        basic_body.extend(tlv(0xa0, &tlv(SEQUENCE, &o.certs.concat())));
    }
    let basic = tlv(SEQUENCE, &basic_body);
    let wrapped = tlv(SEQUENCE, &[tlv(OID, BASIC), tlv(OCTET_STRING, &basic)].concat());
    if o.response_status != 0 {
        return tlv(SEQUENCE, &tlv(der::ENUMERATED, &[o.response_status]));
    }
    tlv(SEQUENCE, &[tlv(der::ENUMERATED, &[0]), tlv(0xa0, &wrapped)].concat())
}

/// The PKCS#8 key of the leaf of `pki`.
pub(crate) fn pkcs8_leaf(pki: &Pki) -> Vec<u8> {
    pki.signer("leaf").1.to_vec()
}
