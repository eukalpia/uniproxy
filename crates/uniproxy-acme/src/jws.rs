//! JOSE pieces for ACME: base64url, ES256 account keys, JWK thumbprints, flattened JWS.
//!
//! Only ES256 (ECDSA P-256 with SHA-256) is supported. Let's Encrypt and Pebble both accept it,
//! and it keeps the key format to one curve.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::digest::{SHA256, digest};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};

use crate::error::Error;

/// base64url without padding (RFC 7515 section 2).
pub fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The JWK thumbprint (RFC 7638) of an EC key, as base64url.
///
/// The canonical JSON has the required members only, in lexicographic order, with no
/// whitespace: `{"crv":...,"kty":"EC","x":...,"y":...}`. The `json!` object below is built in
/// that order and serialized compactly, so the bytes match RFC 7638 section 3.3 even if the
/// `serde_json` map type changes.
pub fn ec_thumbprint(crv: &str, x: &str, y: &str) -> String {
    let canonical = json!({ "crv": crv, "kty": "EC", "x": x, "y": y }).to_string();
    thumbprint_of_canonical(&canonical)
}

/// SHA-256 of `canonical_json`, base64url. This is the thumbprint step of RFC 7638 for any
/// key type; the caller supplies the canonical members.
pub fn thumbprint_of_canonical(canonical_json: &str) -> String {
    b64(digest(&SHA256, canonical_json.as_bytes()).as_ref())
}

/// The HTTP-01 key authorization: `token "." base64url(JWK thumbprint)` (RFC 8555 section 8.1).
pub fn key_authorization(token: &str, thumbprint: &str) -> String {
    format!("{token}.{thumbprint}")
}

/// An ES256 account key.
pub struct AccountKey {
    pair: EcdsaKeyPair,
    pkcs8: Vec<u8>,
    rng: SystemRandom,
}

impl AccountKey {
    /// A fresh random P-256 key.
    pub fn generate() -> Result<AccountKey, Error> {
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| Error::Crypto("ECDSA P-256 key generation failed".into()))?;
        AccountKey::from_pkcs8(doc.as_ref())
    }

    /// Loads a PKCS#8 (DER) P-256 key.
    pub fn from_pkcs8(der: &[u8]) -> Result<AccountKey, Error> {
        let rng = SystemRandom::new();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der, &rng)
            .map_err(|_| Error::Crypto("account key is not a usable P-256 PKCS#8 key".into()))?;
        Ok(AccountKey { pair, pkcs8: der.to_vec(), rng })
    }

    /// The PKCS#8 (DER) encoding, for storage.
    pub fn pkcs8_der(&self) -> &[u8] {
        &self.pkcs8
    }

    /// The public key as an uncompressed point: `0x04 || x || y`.
    pub fn public_point(&self) -> &[u8] {
        self.pair.public_key().as_ref()
    }

    /// The public JWK: `{"crv":"P-256","kty":"EC","x":...,"y":...}`.
    pub fn jwk(&self) -> Value {
        let (x, y) = self.xy();
        json!({ "crv": "P-256", "kty": "EC", "x": x, "y": y })
    }

    /// The JWK thumbprint of the public key.
    pub fn thumbprint(&self) -> String {
        let (x, y) = self.xy();
        ec_thumbprint("P-256", &x, &y)
    }

    /// Signs `input` with ES256. Returns the 64-byte `r || s` signature JWS wants.
    pub fn sign(&self, input: &[u8]) -> Result<Vec<u8>, Error> {
        let sig = self
            .pair
            .sign(&self.rng, input)
            .map_err(|_| Error::Crypto("ES256 signing failed".into()))?;
        Ok(sig.as_ref().to_vec())
    }

    /// A flattened JWS (RFC 7515 section 7.2.2) over `protected` and `payload`. An empty
    /// `payload` is a POST-as-GET (RFC 8555 section 6.3).
    pub fn sign_jws(&self, protected: &Value, payload: &[u8]) -> Result<Value, Error> {
        let protected_json = serde_json::to_vec(protected)
            .map_err(|e| Error::Protocol(format!("protected header: {e}")))?;
        let protected_b64 = b64(&protected_json);
        let payload_b64 = b64(payload);
        let sig = self.sign(format!("{protected_b64}.{payload_b64}").as_bytes())?;
        Ok(json!({
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": b64(&sig),
        }))
    }

    fn xy(&self) -> (String, String) {
        let p = self.public_point();
        (b64(&p[1..33]), b64(&p[33..65]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};

    /// RFC 4648 section 10 vectors, in the URL-safe alphabet without padding.
    #[test]
    fn base64url_rfc4648_vectors_without_padding() {
        let cases: [(&[u8], &str); 7] = [
            (b"", ""),
            (b"f", "Zg"),
            (b"fo", "Zm8"),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg"),
            (b"fooba", "Zm9vYmE"),
            (b"foobar", "Zm9vYmFy"),
        ];
        for (raw, enc) in cases {
            assert_eq!(b64(raw), enc, "encode {raw:?}");
            assert_eq!(URL_SAFE_NO_PAD.decode(enc).unwrap(), raw, "decode {enc}");
        }
    }

    #[test]
    fn base64url_uses_dash_and_underscore() {
        // 0xfb 0xff encodes to "+/8" in the standard alphabet and "-_8" in base64url.
        assert_eq!(b64(&[0xfb, 0xff]), "-_8");
    }

    /// RFC 7638 section 3.1: the canonical JSON of the example RSA key and its thumbprint.
    #[test]
    fn thumbprint_matches_rfc7638_example() {
        let canonical = r#"{"e":"AQAB","kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"}"#;
        assert_eq!(thumbprint_of_canonical(canonical), "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");
    }

    /// The RFC 7515 appendix A.3 P-256 key. Expected value computed independently with
    /// `hashlib` over the canonical JSON `{"crv":"P-256","kty":"EC","x":...,"y":...}`.
    const A3_X: &str = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
    const A3_Y: &str = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";

    #[test]
    fn ec_thumbprint_of_rfc7515_a3_key() {
        assert_eq!(
            ec_thumbprint("P-256", A3_X, A3_Y),
            "oKIywvGUpTVTyxMQ3bwIIeQUudfr_CkLMjCE19ECD-U"
        );
    }

    #[test]
    fn key_authorization_is_token_dot_thumbprint() {
        assert_eq!(key_authorization("abc_-9", "THUMB"), "abc_-9.THUMB");
    }

    /// RFC 7515 appendix A.3.2: the published signature verifies with ring over the published
    /// signing input. This checks our expectations about the signature encoding (r || s).
    #[test]
    fn rfc7515_a3_signature_verifies_with_ring() {
        let signing_input = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";
        let sig = URL_SAFE_NO_PAD
            .decode("DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q")
            .unwrap();
        assert_eq!(sig.len(), 64);
        let x = URL_SAFE_NO_PAD.decode(A3_X).unwrap();
        let y = URL_SAFE_NO_PAD.decode(A3_Y).unwrap();
        let mut point = vec![0x04];
        point.extend_from_slice(&x);
        point.extend_from_slice(&y);
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &point)
            .verify(signing_input.as_bytes(), &sig)
            .expect("RFC 7515 A.3 signature");
    }

    #[test]
    fn generated_key_jwk_and_thumbprint_are_consistent() {
        let key = AccountKey::generate().unwrap();
        let jwk = key.jwk();
        assert_eq!(jwk["kty"], "EC");
        assert_eq!(jwk["crv"], "P-256");
        let x = URL_SAFE_NO_PAD.decode(jwk["x"].as_str().unwrap()).unwrap();
        let y = URL_SAFE_NO_PAD.decode(jwk["y"].as_str().unwrap()).unwrap();
        assert_eq!(x.len(), 32);
        assert_eq!(y.len(), 32);
        assert_eq!(key.public_point().len(), 65);
        assert_eq!(key.thumbprint(), ec_thumbprint("P-256", jwk["x"].as_str().unwrap(), jwk["y"].as_str().unwrap()));
        // Round trip through storage gives the same key.
        let again = AccountKey::from_pkcs8(key.pkcs8_der()).unwrap();
        assert_eq!(again.thumbprint(), key.thumbprint());
    }

    #[test]
    fn jws_has_flattened_structure_and_verifies() {
        let key = AccountKey::generate().unwrap();
        let protected = json!({ "alg": "ES256", "nonce": "n1", "url": "https://ca/new-acct", "jwk": key.jwk() });
        let jws = key.sign_jws(&protected, b"{\"a\":1}").unwrap();

        let obj = jws.as_object().unwrap();
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["payload", "protected", "signature"]);

        let prot_b64 = jws["protected"].as_str().unwrap();
        let prot: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(prot_b64).unwrap()).unwrap();
        assert_eq!(prot, protected);
        let payload_b64 = jws["payload"].as_str().unwrap();
        assert_eq!(URL_SAFE_NO_PAD.decode(payload_b64).unwrap(), b"{\"a\":1}");

        let sig = URL_SAFE_NO_PAD.decode(jws["signature"].as_str().unwrap()).unwrap();
        let input = format!("{prot_b64}.{payload_b64}");
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, key.public_point())
            .verify(input.as_bytes(), &sig)
            .expect("signature over protected.payload");
    }

    #[test]
    fn post_as_get_has_empty_payload() {
        let key = AccountKey::generate().unwrap();
        let jws = key.sign_jws(&json!({ "alg": "ES256", "kid": "https://ca/acct/1", "nonce": "n", "url": "u" }), b"").unwrap();
        assert_eq!(jws["payload"], "");
    }
}

#[cfg(test)]
mod props {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use proptest::prelude::*;

    proptest! {
        /// Any bytes encode to the base64url alphabet without padding, and decode back.
        #[test]
        fn base64url_round_trips(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let enc = b64(&bytes);
            prop_assert!(enc.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
            prop_assert!(!enc.contains('='));
            prop_assert_eq!(URL_SAFE_NO_PAD.decode(&enc).unwrap(), bytes);
        }
    }
}
