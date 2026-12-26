//! `jwt_verify`, `jwt_verify_cert` and `jwt_verify_secret` (configuration.txt 7.3.1): whether a
//! compact JWS is signed with the key of the configuration.
//!
//! The algorithm may come from the token (`jwt_verify(txn.jwt_alg, "pub.pem")` is the example of
//! the manual), so it is the key that decides which algorithms are possible at all: a public key
//! never becomes an HMAC secret, and nothing accepts `none`. In HAProxy a token that says HS256
//! is checked there with the file's name for a secret, unless another rule refuses it.

use std::borrow::Cow;

use ring::{hmac, signature};

use super::crypto::Operand;
use super::encode::{b64_url_decode, b64_url_encode};
use super::jwt_key::{self, PublicKey};
use super::{ConvDef, Data, PrepEnv, Prepared, Scratch, arg_literal, bytes_of, is_var_name};
use crate::ctx::Ctx;
use crate::fetch::ArgSpec;
use crate::sample::{Arg, Kind, Sample};

/// The answers (jwt.c, `enum jwt_vrfy_status`). Only `OK` means that the token is good.
const KO: i64 = 0;
const OK: i64 = 1;
const UNKNOWN_ALG: i64 = -1;
const UNMANAGED_ALG: i64 = -2;
const INVALID_TOKEN: i64 = -3;

/// A token longer than this is refused before anything is decoded.
const MAX_TOKEN: usize = 64 * 1024;

const TWO: ArgSpec = ArgSpec::Some { min: 2, max: 2 };

const fn def(name: &'static str, prep: fn(&[Arg], &PrepEnv) -> Result<Data, String>) -> ConvDef {
    ConvDef { name, args: TWO, sig: "SS", input: &[Kind::Str], out: Kind::Int, prep: Some(prep), f: verify }
}

pub static TABLE: &[ConvDef] = &[
    def("jwt_verify", prep_any),
    def("jwt_verify_cert", prep_public),
    def("jwt_verify_secret", prep_secret),
];

/// The algorithms of RFC 7518, 3.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Hs256,
    Hs384,
    Hs512,
    Rs256,
    Rs384,
    Rs512,
    Ps256,
    Ps384,
    Ps512,
    Es256,
    Es384,
    /// Its curve, P-521, is not in `ring`.
    Es512,
    /// `none`.
    Unsigned,
}

impl Algorithm {
    fn parse(name: &[u8]) -> Option<Self> {
        Some(match name {
            b"HS256" => Self::Hs256,
            b"HS384" => Self::Hs384,
            b"HS512" => Self::Hs512,
            b"RS256" => Self::Rs256,
            b"RS384" => Self::Rs384,
            b"RS512" => Self::Rs512,
            b"PS256" => Self::Ps256,
            b"PS384" => Self::Ps384,
            b"PS512" => Self::Ps512,
            b"ES256" => Self::Es256,
            b"ES384" => Self::Es384,
            b"ES512" => Self::Es512,
            b"none" => Self::Unsigned,
            _ => return None,
        })
    }
}

/// What a signature is checked with.
#[derive(Debug, Clone)]
enum Key {
    Secret(Operand),
    Public(PublicKey),
}

/// How a signature is checked, and with what.
enum Check<'k> {
    Hmac(&'static hmac::Algorithm, &'k Operand),
    Signature(&'static dyn signature::VerificationAlgorithm, &'k [u8]),
}

impl Key {
    /// The check for `alg`, if this key can be used for it.
    fn check(&self, alg: Algorithm) -> Option<Check<'_>> {
        use Algorithm::*;
        Some(match (self, alg) {
            (Key::Secret(s), Hs256) => Check::Hmac(&hmac::HMAC_SHA256, s),
            (Key::Secret(s), Hs384) => Check::Hmac(&hmac::HMAC_SHA384, s),
            (Key::Secret(s), Hs512) => Check::Hmac(&hmac::HMAC_SHA512, s),
            (Key::Public(PublicKey::Rsa(k)), _) => {
                let how: &'static signature::RsaParameters = match alg {
                    Rs256 => &signature::RSA_PKCS1_2048_8192_SHA256,
                    Rs384 => &signature::RSA_PKCS1_2048_8192_SHA384,
                    Rs512 => &signature::RSA_PKCS1_2048_8192_SHA512,
                    Ps256 => &signature::RSA_PSS_2048_8192_SHA256,
                    Ps384 => &signature::RSA_PSS_2048_8192_SHA384,
                    Ps512 => &signature::RSA_PSS_2048_8192_SHA512,
                    _ => return None,
                };
                Check::Signature(how, k)
            }
            (Key::Public(PublicKey::P256(k)), Es256) => Check::Signature(&signature::ECDSA_P256_SHA256_FIXED, k),
            (Key::Public(PublicKey::P384(k)), Es384) => Check::Signature(&signature::ECDSA_P384_SHA384_FIXED, k),
            _ => return None,
        })
    }
}

/// The algorithm of the configuration.
#[derive(Debug, Clone)]
enum Named {
    Lit(Algorithm),
    Var(String),
}

/// The arguments of one of the converters.
#[derive(Debug, Clone)]
pub struct Spec {
    alg: Named,
    key: Key,
}

fn algorithm(args: &[Arg]) -> Result<Named, String> {
    let name = arg_literal(args, 0).unwrap_or_default();
    if is_var_name(&name) {
        return Ok(Named::Var(name));
    }
    match Algorithm::parse(name.as_bytes()) {
        Some(Algorithm::Unsigned) => Err("'none' is no signature: anybody can write such a token".into()),
        Some(Algorithm::Es512) => Err("ES512 is not available: the P-521 curve is missing".into()),
        Some(alg) => Ok(Named::Lit(alg)),
        None => Err(format!("unknown algorithm '{name}'")),
    }
}

/// The arguments with `key`, if an algorithm that is written fits it.
fn spec(alg: Named, key: Key) -> Result<Data, String> {
    if let Named::Lit(a) = alg
        && key.check(a).is_none()
    {
        return Err(match key {
            Key::Secret(_) => "this algorithm needs a public key: use jwt_verify_cert".into(),
            Key::Public(k) => format!("this algorithm does not fit {}", k.kind()),
        });
    }
    Ok(Data::Jwt(Box::new(Spec { alg, key })))
}

fn prep_secret(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    let secret = arg_literal(args, 1).unwrap_or_default();
    let secret = match secret.as_str() {
        "" => return Err("the secret is empty".into()),
        s if is_var_name(s) => Operand::Var(secret),
        _ => Operand::Lit(secret.into_bytes()),
    };
    spec(algorithm(args)?, Key::Secret(secret))
}

fn prep_public(args: &[Arg], env: &PrepEnv) -> Result<Data, String> {
    let alg = algorithm(args)?;
    let file = arg_literal(args, 1).unwrap_or_default();
    if is_var_name(&file) {
        return Err("the file of the key must be written in the configuration, not in a variable".into());
    }
    if env.no_file_reads {
        return Err(format!("reading key file '{file}' from disk is not allowed here"));
    }
    let path = env.base_dir.map_or_else(|| file.clone().into(), |dir| dir.join(&file));
    spec(alg, Key::Public(jwt_key::read(&path)?))
}

/// `jwt_verify`: the algorithm says whether the second argument is a secret or a file. If the
/// algorithm is in a variable it is a file: a secret would have to be guessed from a wrong name.
fn prep_any(args: &[Arg], env: &PrepEnv) -> Result<Data, String> {
    match algorithm(args)? {
        Named::Lit(Algorithm::Hs256 | Algorithm::Hs384 | Algorithm::Hs512) => prep_secret(args, env),
        Named::Lit(_) => prep_public(args, env),
        Named::Var(_) => prep_public(args, env).map_err(|e| format!("{e} (for a secret use jwt_verify_secret)")),
    }
}

/// The parts of a compact JWS.
struct Token<'t> {
    header: &'t [u8],
    payload: &'t [u8],
    /// The header, a dot and the payload.
    signed: &'t [u8],
    signature: &'t [u8],
}

fn parts(token: &[u8]) -> Option<Token<'_>> {
    // The decoder takes `=` for a digit, which would give one token several spellings.
    if token.len() > MAX_TOKEN || token.contains(&b'=') {
        return None;
    }
    let mut dots = token.iter().enumerate().filter(|(_, c)| **c == b'.').map(|(i, _)| i);
    let (first, second) = (dots.next()?, dots.next()?);
    if dots.next().is_some() || second + 1 == token.len() {
        return None;
    }
    Some(Token {
        header: token.get(..first)?,
        payload: token.get(first + 1..second)?,
        signed: token.get(..second)?,
        signature: token.get(second + 1..)?,
    })
}

/// The bytes of a segment, if the segment is spelled the one way that its bytes have. The decoder
/// ignores the bits after the last whole byte, so another spelling would decode to the same bytes.
pub(super) fn canonical(segment: &[u8]) -> Option<Vec<u8>> {
    let bytes = b64_url_decode(segment)?;
    (b64_url_encode(&bytes).as_bytes() == segment).then_some(bytes)
}

/// Whether the header of the token names `alg`, and asks for nothing that is not known here
/// (`crit`; RFC 7515, 4.1.11). `None` when it is not a header.
fn header_agrees(header: &[u8], alg: Algorithm) -> Option<bool> {
    let header = canonical(header)?;
    let serde_json::Value::Object(fields) = serde_json::from_slice(&header).ok()? else { return None };
    let named = fields.get("alg").and_then(|v| v.as_str()).and_then(|n| Algorithm::parse(n.as_bytes()));
    Some(named == Some(alg) && !fields.contains_key("crit"))
}

fn status(spec: &Spec, token: &[u8], ctx: &dyn Ctx) -> Option<i64> {
    let alg = match &spec.alg {
        Named::Lit(a) => *a,
        Named::Var(name) => {
            let Some(bytes) = ctx.var(name).and_then(bytes_of) else {
                return Some(UNKNOWN_ALG);
            };
            match Algorithm::parse(&bytes) {
                Some(a) => a,
                None => return Some(UNKNOWN_ALG),
            }
        }
    };
    let Some(check) = spec.key.check(alg) else { return Some(UNMANAGED_ALG) };
    let Some(token) = parts(token) else { return Some(INVALID_TOKEN) };
    match header_agrees(token.header, alg) {
        Some(true) => {}
        Some(false) => return Some(KO),
        None => return Some(INVALID_TOKEN),
    }
    if canonical(token.payload).is_none() {
        return Some(INVALID_TOKEN);
    }
    let Some(signature) = canonical(token.signature) else { return Some(INVALID_TOKEN) };
    let good = match check {
        Check::Hmac(how, secret) => {
            let Some(secret) = (match secret {
                Operand::Lit(v) => Some(Cow::Borrowed(v.as_slice())),
                Operand::Var(name) => ctx.var(name).and_then(bytes_of),
            }) else {
                return Some(KO);
            };
            // Anybody can sign with an empty secret: a variable that was not filled proves nothing.
            // The comparison takes the same time for every tag.
            !secret.is_empty() && hmac::verify(&hmac::Key::new(*how, &secret), token.signed, &signature).is_ok()
        }
        Check::Signature(how, key) => signature::UnparsedPublicKey::new(how, key).verify(token.signed, &signature).is_ok(),
    };
    Some(if good { OK } else { KO })
}

fn verify<'s>(s: Sample<'s>, p: &Prepared, ctx: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Jwt(spec) = &p.data else { return None };
    status(spec, &bytes_of(s)?, ctx).map(Sample::Int)
}
