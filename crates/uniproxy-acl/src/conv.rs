//! Converters (configuration.txt 7.3.1).
//!
//! A converter is a [`ConvDef`] in [`TABLE`]. Configuration is checked once by [`prepare`],
//! which validates the arguments against the converter's signature and runs its `prep` hook
//! (regex compilation, map loading, JSON path parsing, ...). The result is a [`Prepared`] that
//! [`ConvFn`] receives on every evaluation.
//!
//! Argument signature letters (`ConvDef::sig`, one per argument position):
//! - `i`: an integer, or a variable name (`txn.x`) read at evaluation time.
//! - `v`: a variable name only.
//! - `s`: a literal string (an integer literal is accepted and taken as its decimal text).
//! - `S`: a variable name when the text has the form of one, otherwise a literal string.
//!
//! Converters that build a new string allocate it. Pure integer converters do not.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use regex::bytes::Regex;
use ring::{digest, hmac};

use crate::cast::cast;
use crate::ctx::Ctx;
use crate::fetch::ArgSpec;
use crate::lists::{Columns, List, Lists};
use crate::sample::{Arg, Kind, Sample};
use crate::var_cond::VarCond;

mod addr;
mod capture_write;
mod crypto;
mod aes_cbc;
mod jwe;
pub use jwe::{ALGORITHMS as JWE_ALGORITHMS, ENCRYPTIONS as JWE_ENCRYPTIONS, allow_only as allow_only_jwe};
mod curve;
mod date;
mod debug;
mod effect;
mod encode;
mod fingerprint;
mod fix;
mod hash;
mod int;
mod json;
mod jwt;
mod jwt_key;
mod map;
mod mmdb;
mod mqtt;
mod net;
mod not_impl;
mod ocsp_err;
mod proto;
mod rfc7239;
mod rfc7239_parse;
mod runtime;
mod string;
mod table;
mod token_keys;
mod tr;
mod var_write;
mod when;
mod x509_err;

pub use debug::DEBUG_MAX;
pub use x509_err::is_error as is_x509_error;
pub use effect::Effect;
pub use hash::{crc32c, xxh64};
pub use json::{JsonPath, JsonStep};
pub use map::Lookup;
pub use mmdb::Question as MmdbQuestion;
pub use token_keys::TokenKeys;
pub(crate) use table::takes_table;
use addr::{c_host_only, c_ipmask, c_port_only, prep_ipmask};
use date::{c_date, c_http_date, c_ltime, c_ms_ltime, c_ms_utime, c_us_ltime, c_us_utime, c_utime, prep_http_date, prep_time};
use encode::{c_b64dec, c_base2, c_base64, c_be2dec, c_be2hex, c_be_sort, c_bytes_entry, c_hex, c_hex2i, c_le2dec, c_param, c_ub64dec, c_ub64enc, c_url_dec, c_url_enc, prep_param, prep_url_dec};
use hash::{c_crc32, c_crc32c, c_digest, c_djb2, c_hmac, c_sdbm, c_sha1, c_sha2, c_wt6, c_xxh3, c_xxh32, c_xxh64, prep_avalanche, prep_digest, prep_hmac, prep_sha2};
use int::{c_add, c_and, c_bool, c_cpl, c_div, c_even, c_hdng_rej_name, c_htonl, c_iif, c_mod, c_mul, c_neg, c_not, c_odd, c_or, c_sub, c_xor};
use json::{c_json, c_json_query, c_jwt_header_query, c_jwt_payload_query, prep_json, prep_json_query, prep_jwt_query};
use map::{c_map, prep_map_named};
use mmdb::{c_mmdb, prep_mmdb};
use string::{c_add_item, c_concat, c_cut_crlf, c_field, c_language, c_length, c_lower, c_ltrim, c_nbsrv, c_regsub, c_reverse, c_reverse_dom, c_rtrim, c_secure_memcmp, c_strcmp, c_upper, c_word, prep_add_item, prep_char_set, prep_field, prep_language, prep_regsub};
use tr::{c_has_ctl, c_tr, prep_has_ctl, prep_tr};
use capture_write::{c_capture, prep_capture_req, prep_capture_res};
use debug::{c_debug, prep_debug};
use var_write::{c_set_var, c_unset_var, prep_set_var, prep_unset_var};
use when::{c_when, prep_when};
use ocsp_err::c_ocsp_check_err_str;
use x509_err::c_x509_v_err_str;

#[cfg(test)]
use hash::xxh32;

/// Reusable buffer for converters that build bytes. Currently unused by the built-in
/// converters, which return owned buffers; kept so the evaluation signature is stable.
#[derive(Debug, Default)]
pub struct Scratch {
    pub buf: Vec<u8>,
}

/// Configuration-time state of one converter invocation.
#[derive(Debug, Clone)]
pub struct Prepared {
    pub args: Vec<Arg>,
    pub data: Data,
    /// The output type, which can depend on arguments (`json_query(...,int)`).
    pub out: Kind,
}

/// What a converter keeps from configuration time.
#[derive(Debug, Clone)]
pub enum Data {
    None,
    Flag(bool),
    Byte(u8),
    /// Set of bytes, for `ltrim` and `rtrim`.
    Set(Box<[bool; 256]>),
    Subst { re: Regex, repl: String, global: bool },
    Map(Arc<Lookup>),
    /// `mmdb`: the database, and what is asked of it.
    Mmdb(Arc<mmdb::Question>),
    Json { path: JsonPath, int: bool },
    Digest(&'static digest::Algorithm),
    Hmac { alg: &'static hmac::Algorithm, key: Option<Arc<[u8]>> },
    Languages(Vec<Vec<u8>>),
    IpMask { v4: Option<u32>, v6: Option<u128> },
    /// `tr`: a 256-entry table (output byte per input byte, or keep flag with `delete`).
    Table { delete: bool, table: Box<[u8; 256]> },
    /// `has_ctl`: the mask of control characters to look for (bit `c` for 0x00-0x1F, bit 32 for DEL).
    Mask(u64),
    /// `aes_gcm_dec`: the AEAD parameters, see [`crypto`].
    Aead(Box<crypto::AeadSpec>),
    /// `jwt_decrypt_secret` and `jwt_decrypt_jwk`: the key source.
    Jwe(Box<jwe::Spec>),
    /// `aes_gcm_enc`: the AEAD parameters, and the variable the tag goes to.
    AeadSeal { spec: Box<crypto::AeadSpec>, tag: Arc<str> },
    /// `aes_cbc_enc` and `aes_cbc_dec`: the key size, the IV and the key.
    AesCbc(Box<aes_cbc::CbcSpec>),
    /// `curve2name`: the naming convention of the output.
    Curve(curve::Format),
    /// `protobuf` and `ungrpc`: the field path and type, see [`proto`].
    Proto(Box<proto::ProtoSpec>),
    /// `utime`, `ltime` and their ms and us forms: the format.
    Time(uniproxy_time::Format),
    /// `jwt_verify*`: the algorithm and the key.
    Jwt(Box<jwt::Spec>),
    /// `set-var` and `unset-var`: the variable, and the conditions of `set-var`.
    VarWrite { name: Arc<str>, conds: Vec<VarCond> },
    /// `capture-req` and `capture-res`: the slot, and whether it is a response slot.
    CaptureWrite { response: bool, id: usize },
    /// `debug`: the prefix of its lines.
    Debug { prefix: Arc<str> },
    /// `when`: the condition.
    When(Box<when::Spec>),
}

/// Where the configuration-time environment comes from: the directory that relative file names
/// (`map(...)`) are resolved against, and the stick tables.
#[derive(Debug, Clone, Copy, Default)]
pub struct PrepEnv<'a> {
    pub base_dir: Option<&'a Path>,
    /// The stick tables there are, when that is known.
    pub tables: Option<&'a HashSet<String>>,
    /// The frontends and the backends there are, when that is known.
    pub names: Option<&'a crate::names::Names>,
    /// The lists of the configuration. Without, each use of a file has a list of its own.
    pub lists: Option<&'a Arc<Lists>>,
    /// The named ACLs, for `when(acl,<name>)`.
    pub acls: Option<&'a HashMap<String, Arc<crate::cond::Acl>>>,
    /// When true, compiling an expression may not open new files from disk (already-loaded lists
    /// and `virt@` lists remain usable). Set for runtime-compiled expressions.
    pub no_file_reads: bool,
    /// When true, an expression may not read the environment of the process (`env`).
    pub no_environment: bool,
}

impl PrepEnv<'_> {
    pub(crate) fn list(&self, name: &str, columns: Columns) -> Result<Arc<List>, String> {
        match self.lists {
            Some(lists) => lists.open(name, self.base_dir, columns, self.no_file_reads),
            None => Lists::default().open(name, self.base_dir, columns, self.no_file_reads),
        }
    }

    pub(crate) fn database(&self, name: &str) -> Result<Arc<crate::mmdb::Database>, String> {
        match self.lists {
            Some(lists) => lists.database(name, self.base_dir, self.no_file_reads),
            None => Lists::default().database(name, self.base_dir, self.no_file_reads),
        }
    }

    pub(crate) fn check_table(&self, name: &str) -> Result<(), String> {
        match self.tables {
            Some(t) if !t.contains(name) => Err(format!("there is no stick table '{name}'")),
            _ => Ok(()),
        }
    }
}

pub type PrepFn = fn(&[Arg], &PrepEnv) -> Result<Data, String>;

/// Evaluation: takes the input sample, the prepared state, the context (for variables) and the
/// scratch buffer, and returns the output sample (or `None` for a missing value).
pub type ConvFn = for<'s> fn(Sample<'s>, &Prepared, &dyn Ctx, &mut Scratch) -> Option<Sample<'s>>;

pub struct ConvDef {
    pub name: &'static str,
    pub args: ArgSpec,
    pub sig: &'static str,
    pub input: &'static [Kind],
    pub out: Kind,
    pub prep: Option<PrepFn>,
    pub f: ConvFn,
}

impl ConvDef {
    /// Whether it gives the verdict on a signed token.
    pub fn of_token(&self) -> bool {
        self.name.starts_with("jwt_verify")
    }
}

/// Whether a converter gives back a sample of the type it was given (`set-var`, 7.3.1 "same").
pub fn keeps_type(name: &str) -> bool {
    matches!(name, "set-var" | "unset-var" | "capture-req" | "capture-res" | "when" | "debug")
}

/// Finds a converter by its exact name (`map_str_int`, `lower`, ...).
pub fn lookup(name: &str) -> Option<&'static ConvDef> {
    TABLE
        .iter()
        .chain(MAP_TABLE.iter())
        .chain(table::tables())
        .chain(rfc7239::TABLE.iter())
        .chain(jwt::TABLE.iter())
        .chain(mqtt::TABLE.iter())
        .find(|d| d.name == name)
}

/// Checks the argument count and types of `def` and runs its preparation.
pub fn prepare(def: &'static ConvDef, args: &[Arg], env: &PrepEnv) -> Result<Prepared, String> {
    match def.args {
        ArgSpec::None if !args.is_empty() => {
            return Err(format!("converter '{}' takes no arguments", def.name));
        }
        ArgSpec::Some { min, max } if args.len() < usize::from(min) || args.len() > usize::from(max) => {
            return Err(format!(
                "converter '{}' expects {} argument(s), got {}",
                def.name,
                arity_text(min, max),
                args.len()
            ));
        }
        _ => {}
    }
    let sig = def.sig.as_bytes();
    for (i, a) in args.iter().enumerate() {
        let letter = sig.get(i).copied().unwrap_or(b'S');
        match (letter, a) {
            (b'i', Arg::Int(_)) | (b'S', _) | (b's', Arg::Str(_)) | (b's', Arg::Int(_)) => {}
            (b's', Arg::Net(..)) => return Err(format!("'{}' argument {} is not a string", def.name, i + 1)),
            (b'i', Arg::Str(s)) if is_var_name(s) => {}
            // An empty variable argument is allowed (`add_item(",",,"(x)")`): nothing is added.
            (b'v', Arg::Str(s)) if s.is_empty() || is_var_name(s) => {}
            (b'i', _) => {
                return Err(format!(
                    "'{}' argument {} must be an integer or a variable name",
                    def.name,
                    i + 1
                ));
            }
            (b'v', _) => {
                return Err(format!("'{}' argument {} must be a variable name (scope.name)", def.name, i + 1));
            }
            _ => {}
        }
    }
    table::check(def, args, env)?;
    let data = if def.name.starts_with("map") {
        prep_map_named(def.name, args, env).map_err(|e| format!("converter '{}': {e}", def.name))?
    } else {
        match def.prep {
            Some(p) => p(args, env).map_err(|e| format!("converter '{}': {e}", def.name))?,
            None => Data::None,
        }
    };
    let out = match &data {
        Data::Json { int: true, .. } => Kind::Int,
        Data::Proto(spec) => proto::output_kind(spec),
        _ => def.out,
    };
    Ok(Prepared { args: args.to_vec(), data, out })
}

fn arity_text(min: u8, max: u8) -> String {
    if min == max {
        min.to_string()
    } else {
        format!("{min} to {max}")
    }
}

/// Whether `s` names a variable: a known scope, a dot, then an identifier (2.8).
pub fn is_var_name(s: &str) -> bool {
    let Some((scope, name)) = s.split_once('.') else {
        return false;
    };
    matches!(scope, "proc" | "sess" | "txn" | "req" | "res")
        && !name.is_empty()
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
}

// ---------------------------------------------------------------------------------------------
// Helpers shared by converter bodies.
// ---------------------------------------------------------------------------------------------

/// The literal argument at `idx` as a string (an integer literal in decimal).
fn arg_literal(args: &[Arg], idx: usize) -> Option<String> {
    match args.get(idx)? {
        Arg::Int(v) => Some(v.to_string()),
        Arg::Str(s) => Some(s.clone()),
        Arg::Net(..) => None,
    }
}

/// The most bytes that `regsub` and `map_regm` make of a text, if that was not longer itself. The
/// replacement may take the text of the client any number of times.
const MAX_RESULT: usize = 256 * 1024;

/// The bytes of a sample, casting to string when needed (binary casts truncate at NUL).
fn bytes_of(s: Sample<'_>) -> Option<Cow<'_, [u8]>> {
    match s {
        Sample::Str(c) | Sample::Bin(c) => Some(c),
        other => match cast(other, Kind::Str) {
            Some(Sample::Str(c)) => Some(c),
            _ => None,
        },
    }
}

fn int_of(s: Sample<'_>) -> Option<i64> {
    match cast(s, Kind::Int) {
        Some(Sample::Int(v)) => Some(v),
        _ => None,
    }
}

/// An integer operand: a literal, or the value of a variable in the context.
fn int_operand(p: &Prepared, idx: usize, ctx: &dyn Ctx) -> Option<i64> {
    match p.args.get(idx)? {
        Arg::Int(v) => Some(*v),
        Arg::Str(name) => int_of(ctx.var(name)?),
        Arg::Net(..) => None,
    }
}

/// A string operand: a literal (decimal for an integer literal) or a variable's bytes.
fn bytes_operand<'c>(p: &Prepared, idx: usize, ctx: &'c dyn Ctx) -> Option<Cow<'c, [u8]>> {
    match p.args.get(idx)? {
        Arg::Int(v) => Some(Cow::Owned(v.to_string().into_bytes())),
        Arg::Str(name) if is_var_name(name) => bytes_of(ctx.var(name)?),
        Arg::Str(name) => Some(Cow::Owned(name.as_bytes().to_vec())),
        Arg::Net(..) => None,
    }
}

/// The literal string argument at `idx` (configuration-time only).
fn literal_arg(p: &Prepared, idx: usize) -> Option<String> {
    match p.args.get(idx)? {
        Arg::Int(v) => Some(v.to_string()),
        Arg::Str(s) => Some(s.clone()),
        Arg::Net(..) => None,
    }
}

fn str_out(v: Vec<u8>) -> Option<Sample<'static>> {
    Some(Sample::Str(Cow::Owned(v)))
}

fn int_out(v: i64) -> Option<Sample<'static>> {
    Some(Sample::Int(v))
}

// ---------------------------------------------------------------------------------------------
// Table.
// ---------------------------------------------------------------------------------------------

const fn some(min: u8, max: u8) -> ArgSpec {
    ArgSpec::Some { min, max }
}

macro_rules! map_defs {
    ($( ($name:literal, $input:expr, $out:expr) ),* $(,)?) => {
        &[ $( ConvDef {
            name: $name,
            args: some(1, 2),
            sig: "sS",
            input: $input,
            out: $out,
            prep: None,
            f: c_map,
        } ),* ]
    };
}

const STR_IN: &[Kind] = &[Kind::Str];
const INT_IN: &[Kind] = &[Kind::Int];
const IP_IN: &[Kind] = &[Kind::Ip];
const BIN_IN: &[Kind] = &[Kind::Bin];
const BOOL_IN: &[Kind] = &[Kind::Bool];
const ANY_IN: &[Kind] = &[Kind::Bool, Kind::Int, Kind::Ip, Kind::Str, Kind::Bin];
const INT_OUT_IN: &[Kind] = &[Kind::Int];

pub use not_impl::NOT_IMPLEMENTED;

/// Converters implemented here. `NOT_IMPLEMENTED` lists the rest of section 7.3.1.
pub static TABLE: &[ConvDef] = &[
    ConvDef { name: "add", args: some(1, 1), sig: "i", input: INT_IN, out: Kind::Int, prep: None, f: c_add },
    ConvDef { name: "sub", args: some(1, 1), sig: "i", input: INT_IN, out: Kind::Int, prep: None, f: c_sub },
    ConvDef { name: "mul", args: some(1, 1), sig: "i", input: INT_IN, out: Kind::Int, prep: None, f: c_mul },
    ConvDef { name: "div", args: some(1, 1), sig: "i", input: INT_IN, out: Kind::Int, prep: None, f: c_div },
    ConvDef { name: "mod", args: some(1, 1), sig: "i", input: INT_IN, out: Kind::Int, prep: None, f: c_mod },
    ConvDef { name: "and", args: some(1, 1), sig: "i", input: INT_IN, out: Kind::Int, prep: None, f: c_and },
    ConvDef { name: "or", args: some(1, 1), sig: "i", input: INT_IN, out: Kind::Int, prep: None, f: c_or },
    ConvDef { name: "xor", args: some(1, 1), sig: "i", input: INT_IN, out: Kind::Int, prep: None, f: c_xor },
    ConvDef { name: "neg", args: ArgSpec::None, sig: "", input: INT_IN, out: Kind::Int, prep: None, f: c_neg },
    ConvDef { name: "cpl", args: ArgSpec::None, sig: "", input: INT_IN, out: Kind::Int, prep: None, f: c_cpl },
    ConvDef { name: "htonl", args: ArgSpec::None, sig: "", input: INT_IN, out: Kind::Int, prep: None, f: c_htonl },
    ConvDef { name: "bool", args: ArgSpec::None, sig: "", input: INT_IN, out: Kind::Bool, prep: None, f: c_bool },
    ConvDef { name: "odd", args: ArgSpec::None, sig: "", input: INT_IN, out: Kind::Bool, prep: None, f: c_odd },
    ConvDef { name: "even", args: ArgSpec::None, sig: "", input: INT_IN, out: Kind::Bool, prep: None, f: c_even },
    ConvDef { name: "not", args: ArgSpec::None, sig: "", input: INT_IN, out: Kind::Bool, prep: None, f: c_not },
    ConvDef { name: "lower", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Str, prep: None, f: c_lower },
    ConvDef { name: "upper", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Str, prep: None, f: c_upper },
    ConvDef { name: "length", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Int, prep: None, f: c_length },
    ConvDef { name: "reverse", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Str, prep: None, f: c_reverse },
    ConvDef { name: "reverse_dom", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Str, prep: None, f: c_reverse_dom },
    ConvDef { name: "cut_crlf", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Str, prep: None, f: c_cut_crlf },
    ConvDef { name: "mmdb", args: some(2, 3), sig: "sss", input: IP_IN, out: Kind::Str, prep: Some(prep_mmdb), f: c_mmdb },
    ConvDef { name: "ltrim", args: some(1, 1), sig: "s", input: STR_IN, out: Kind::Str, prep: Some(prep_char_set), f: c_ltrim },
    ConvDef { name: "rtrim", args: some(1, 1), sig: "s", input: STR_IN, out: Kind::Str, prep: Some(prep_char_set), f: c_rtrim },
    ConvDef { name: "concat", args: some(0, 3), sig: "svs", input: STR_IN, out: Kind::Str, prep: None, f: c_concat },
    ConvDef { name: "add_item", args: some(1, 3), sig: "svs", input: STR_IN, out: Kind::Str, prep: Some(prep_add_item), f: c_add_item },
    ConvDef { name: "strcmp", args: some(1, 1), sig: "v", input: STR_IN, out: Kind::Int, prep: None, f: c_strcmp },
    ConvDef { name: "secure_memcmp", args: some(1, 1), sig: "v", input: STR_IN, out: Kind::Bool, prep: None, f: c_secure_memcmp },
    ConvDef { name: "url_enc", args: some(0, 1), sig: "s", input: STR_IN, out: Kind::Str, prep: None, f: c_url_enc },
    ConvDef { name: "url_dec", args: some(0, 1), sig: "i", input: STR_IN, out: Kind::Str, prep: Some(prep_url_dec), f: c_url_dec },
    ConvDef { name: "bytes", args: some(1, 2), sig: "ii", input: BIN_IN, out: Kind::Bin, prep: None, f: c_bytes_entry },
    ConvDef { name: "be2dec", args: some(2, 3), sig: "sii", input: BIN_IN, out: Kind::Str, prep: None, f: c_be2dec },
    ConvDef { name: "le2dec", args: some(2, 3), sig: "sii", input: BIN_IN, out: Kind::Str, prep: None, f: c_le2dec },
    ConvDef { name: "be2hex", args: some(0, 3), sig: "sii", input: BIN_IN, out: Kind::Str, prep: None, f: c_be2hex },
    ConvDef { name: "be_sort", args: some(1, 1), sig: "i", input: BIN_IN, out: Kind::Bin, prep: None, f: c_be_sort },
    ConvDef { name: "base2", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Str, prep: None, f: c_base2 },
    ConvDef { name: "hex", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Str, prep: None, f: c_hex },
    ConvDef { name: "hex2i", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: c_hex2i },
    ConvDef { name: "base64", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Str, prep: None, f: c_base64 },
    ConvDef { name: "b64dec", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Bin, prep: None, f: c_b64dec },
    ConvDef { name: "ub64enc", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Str, prep: None, f: c_ub64enc },
    ConvDef { name: "hdng_rej_name", args: ArgSpec::None, sig: "", input: INT_IN, out: Kind::Str, prep: None, f: c_hdng_rej_name },
    ConvDef { name: "nbsrv", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Int, prep: None, f: c_nbsrv },
    ConvDef { name: "ub64dec", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Bin, prep: None, f: c_ub64dec },
    ConvDef { name: "field", args: some(2, 3), sig: "isi", input: STR_IN, out: Kind::Str, prep: Some(prep_field), f: c_field },
    ConvDef { name: "word", args: some(2, 3), sig: "isi", input: STR_IN, out: Kind::Str, prep: Some(prep_field), f: c_word },
    ConvDef { name: "regsub", args: some(2, 3), sig: "sss", input: STR_IN, out: Kind::Str, prep: Some(prep_regsub), f: c_regsub },
    ConvDef { name: "param", args: some(1, 2), sig: "ss", input: STR_IN, out: Kind::Str, prep: Some(prep_param), f: c_param },
    ConvDef { name: "host_only", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Str, prep: None, f: c_host_only },
    ConvDef { name: "port_only", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Int, prep: None, f: c_port_only },
    ConvDef { name: "ipmask", args: some(1, 2), sig: "ss", input: IP_IN, out: Kind::Ip, prep: Some(prep_ipmask), f: c_ipmask },
    ConvDef { name: "utime", args: some(1, 2), sig: "si", input: INT_IN, out: Kind::Str, prep: Some(prep_time), f: c_utime },
    ConvDef { name: "ltime", args: some(1, 2), sig: "si", input: INT_IN, out: Kind::Str, prep: Some(prep_time), f: c_ltime },
    ConvDef { name: "ms_utime", args: some(1, 2), sig: "si", input: INT_IN, out: Kind::Str, prep: Some(prep_time), f: c_ms_utime },
    ConvDef { name: "ms_ltime", args: some(1, 2), sig: "si", input: INT_IN, out: Kind::Str, prep: Some(prep_time), f: c_ms_ltime },
    ConvDef { name: "us_utime", args: some(1, 2), sig: "si", input: INT_IN, out: Kind::Str, prep: Some(prep_time), f: c_us_utime },
    ConvDef { name: "us_ltime", args: some(1, 2), sig: "si", input: INT_IN, out: Kind::Str, prep: Some(prep_time), f: c_us_ltime },
    ConvDef { name: "http_date", args: some(0, 2), sig: "is", input: INT_IN, out: Kind::Str, prep: Some(prep_http_date), f: c_http_date },
    ConvDef { name: "date", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Int, prep: None, f: c_date },
    ConvDef { name: "iif", args: some(2, 2), sig: "ss", input: BOOL_IN, out: Kind::Str, prep: None, f: c_iif },
    ConvDef { name: "language", args: some(1, 2), sig: "ss", input: STR_IN, out: Kind::Str, prep: Some(prep_language), f: c_language },
    ConvDef { name: "json", args: some(0, 1), sig: "s", input: STR_IN, out: Kind::Str, prep: Some(prep_json), f: c_json },
    ConvDef { name: "json_query", args: some(1, 2), sig: "ss", input: STR_IN, out: Kind::Str, prep: Some(prep_json_query), f: c_json_query },
    ConvDef { name: "jwt_header_query", args: some(0, 2), sig: "ss", input: STR_IN, out: Kind::Str, prep: Some(prep_jwt_query), f: c_jwt_header_query },
    ConvDef { name: "jwt_payload_query", args: some(0, 2), sig: "ss", input: STR_IN, out: Kind::Str, prep: Some(prep_jwt_query), f: c_jwt_payload_query },
    ConvDef { name: "digest", args: some(1, 1), sig: "s", input: BIN_IN, out: Kind::Bin, prep: Some(prep_digest), f: c_digest },
    ConvDef { name: "hmac", args: some(2, 2), sig: "sS", input: BIN_IN, out: Kind::Bin, prep: Some(prep_hmac), f: c_hmac },
    ConvDef { name: "sha1", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Bin, prep: None, f: c_sha1 },
    ConvDef { name: "sha2", args: some(0, 1), sig: "i", input: BIN_IN, out: Kind::Bin, prep: Some(prep_sha2), f: c_sha2 },
    ConvDef { name: "djb2", args: some(0, 1), sig: "i", input: BIN_IN, out: Kind::Int, prep: Some(prep_avalanche), f: c_djb2 },
    ConvDef { name: "sdbm", args: some(0, 1), sig: "i", input: BIN_IN, out: Kind::Int, prep: Some(prep_avalanche), f: c_sdbm },
    ConvDef { name: "crc32", args: some(0, 1), sig: "i", input: BIN_IN, out: Kind::Int, prep: Some(prep_avalanche), f: c_crc32 },
    ConvDef { name: "crc32c", args: some(0, 1), sig: "i", input: BIN_IN, out: Kind::Int, prep: Some(prep_avalanche), f: c_crc32c },
    ConvDef { name: "xxh32", args: some(0, 1), sig: "i", input: BIN_IN, out: Kind::Int, prep: None, f: c_xxh32 },
    ConvDef { name: "xxh64", args: some(0, 1), sig: "i", input: BIN_IN, out: Kind::Int, prep: None, f: c_xxh64 },
    ConvDef { name: "xxh3", args: some(0, 1), sig: "i", input: BIN_IN, out: Kind::Int, prep: None, f: c_xxh3 },
    ConvDef { name: "wt6", args: some(0, 1), sig: "i", input: BIN_IN, out: Kind::Int, prep: Some(prep_avalanche), f: c_wt6 },
    ConvDef { name: "tr", args: some(1, 3), sig: "sss", input: BIN_IN, out: Kind::Bin, prep: Some(prep_tr), f: c_tr },
    ConvDef { name: "has_ctl", args: some(0, 1), sig: "s", input: BIN_IN, out: Kind::Bool, prep: Some(prep_has_ctl), f: c_has_ctl },
    ConvDef { name: "eth.data", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Bin, prep: None, f: net::c_eth_data },
    ConvDef { name: "eth.dst", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Bin, prep: None, f: net::c_eth_dst },
    ConvDef { name: "eth.hdr", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Bin, prep: None, f: net::c_eth_hdr },
    ConvDef { name: "eth.proto", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_eth_proto },
    ConvDef { name: "eth.src", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Bin, prep: None, f: net::c_eth_src },
    ConvDef { name: "eth.vlan", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_eth_vlan },
    ConvDef { name: "ip.data", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Bin, prep: None, f: net::c_ip_data },
    ConvDef { name: "ip.df", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_ip_df },
    ConvDef { name: "ip.dst", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Ip, prep: None, f: net::c_ip_dst },
    ConvDef { name: "ip.hdr", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Bin, prep: None, f: net::c_ip_hdr },
    ConvDef { name: "ip.proto", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_ip_proto },
    ConvDef { name: "ip.src", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Ip, prep: None, f: net::c_ip_src },
    ConvDef { name: "ip.tos", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_ip_tos },
    ConvDef { name: "ip.ttl", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_ip_ttl },
    ConvDef { name: "ip.ver", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_ip_ver },
    ConvDef { name: "tcp.dst", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_tcp_dst },
    ConvDef { name: "tcp.flags", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_tcp_flags },
    ConvDef { name: "tcp.options.mss", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_tcp_opt_mss },
    ConvDef { name: "tcp.options.sack", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_tcp_opt_sack },
    ConvDef { name: "tcp.options.tsopt", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_tcp_opt_tsopt },
    ConvDef { name: "tcp.options.tsval", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_tcp_opt_tsval },
    ConvDef { name: "tcp.options.wscale", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_tcp_opt_wscale },
    ConvDef { name: "tcp.options.wsopt", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_tcp_opt_wsopt },
    ConvDef { name: "tcp.options_list", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Bin, prep: None, f: net::c_tcp_options_list },
    ConvDef { name: "tcp.seq", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_tcp_seq },
    ConvDef { name: "tcp.src", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_tcp_src },
    ConvDef { name: "tcp.win", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Int, prep: None, f: net::c_tcp_win },
    ConvDef { name: "ip.fp", args: some(0, 1), sig: "i", input: BIN_IN, out: Kind::Bin, prep: Some(net::prep_ip_fp), f: net::c_ip_fp },
    ConvDef { name: "fix_is_valid", args: ArgSpec::None, sig: "", input: BIN_IN, out: Kind::Bool, prep: None, f: fix::c_fix_is_valid },
    ConvDef { name: "fix_tag_value", args: some(1, 1), sig: "s", input: BIN_IN, out: Kind::Bin, prep: Some(fix::prep_fix_tag_value), f: fix::c_fix_tag_value },
    ConvDef { name: "protobuf", args: some(1, 2), sig: "ss", input: BIN_IN, out: Kind::Bin, prep: Some(proto::prep_protobuf), f: proto::c_protobuf },
    ConvDef { name: "ungrpc", args: some(1, 2), sig: "ss", input: BIN_IN, out: Kind::Bin, prep: Some(proto::prep_ungrpc), f: proto::c_ungrpc },
    ConvDef { name: "aes_cbc_enc", args: some(3, 4), sig: "iSSS", input: BIN_IN, out: Kind::Bin, prep: Some(aes_cbc::prep_aes_cbc_enc), f: aes_cbc::c_aes_cbc },
    ConvDef { name: "aes_cbc_dec", args: some(3, 4), sig: "iSSS", input: BIN_IN, out: Kind::Bin, prep: Some(aes_cbc::prep_aes_cbc_dec), f: aes_cbc::c_aes_cbc },
    ConvDef { name: "jwt_decrypt_secret", args: some(1, 1), sig: "S", input: STR_IN, out: Kind::Bin, prep: Some(jwe::prep_secret), f: jwe::c_jwe },
    ConvDef { name: "jwt_decrypt_jwk", args: some(1, 1), sig: "S", input: STR_IN, out: Kind::Bin, prep: Some(jwe::prep_jwk), f: jwe::c_jwe },
    ConvDef { name: "aes_gcm_enc", args: some(4, 5), sig: "iSSvS", input: BIN_IN, out: Kind::Bin, prep: Some(crypto::prep_aes_gcm_enc), f: crypto::c_aes_gcm_enc },
    ConvDef {
        name: "aes_gcm_dec",
        args: some(4, 5),
        sig: "iSSSS",
        input: BIN_IN,
        out: Kind::Bin,
        prep: Some(crypto::prep_aes_gcm_dec),
        f: crypto::c_aes_gcm_dec,
    },
    ConvDef {
        name: "curve2name",
        args: some(1, 1),
        sig: "s",
        input: &[Kind::Int, Kind::Str],
        out: Kind::Str,
        prep: Some(curve::prep_curve2name),
        f: curve::c_curve2name,
    },
    ConvDef { name: "debug", args: some(0, 2), sig: "ss", input: ANY_IN, out: Kind::Str, prep: Some(prep_debug), f: c_debug },
    ConvDef { name: "when", args: some(1, 2), sig: "ss", input: ANY_IN, out: Kind::Str, prep: Some(prep_when), f: c_when },
    ConvDef { name: "capture-req", args: some(1, 1), sig: "i", input: ANY_IN, out: Kind::Str, prep: Some(prep_capture_req), f: c_capture },
    ConvDef { name: "capture-res", args: some(1, 1), sig: "i", input: ANY_IN, out: Kind::Str, prep: Some(prep_capture_res), f: c_capture },
    ConvDef { name: "set-var", args: some(1, 9), sig: "vssssssss", input: ANY_IN, out: Kind::Str, prep: Some(prep_set_var), f: c_set_var },
    ConvDef { name: "unset-var", args: some(1, 1), sig: "v", input: ANY_IN, out: Kind::Str, prep: Some(prep_unset_var), f: c_unset_var },
    ConvDef { name: "srv_is_up", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Bool, prep: None, f: runtime::c_srv_is_up },
    ConvDef { name: "srv_queue", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Int, prep: None, f: runtime::c_srv_queue },
    ConvDef { name: "fe_exists", args: ArgSpec::None, sig: "", input: STR_IN, out: Kind::Bool, prep: None, f: runtime::c_fe_exists },
    ConvDef {
        name: "x509_v_err_str",
        args: ArgSpec::None,
        sig: "",
        input: INT_IN,
        out: Kind::Str,
        prep: None,
        f: c_x509_v_err_str,
    },
    ConvDef {
        name: "ocsp_check_err_str",
        args: ArgSpec::None,
        sig: "",
        input: INT_IN,
        out: Kind::Str,
        prep: None,
        f: c_ocsp_check_err_str,
    },
];

/// The map converters, one per matching method and output type (7.3.1, map_*), plus `map`
/// (an alias for `map_str`). Their preparation is by name, see [`prep_map_named`].
pub static MAP_TABLE: &[ConvDef] = map_defs![
    ("map", STR_IN, Kind::Str),
    ("map_str", STR_IN, Kind::Str),
    ("map_str_int", STR_IN, Kind::Int),
    ("map_str_ip", STR_IN, Kind::Ip),
    ("map_str_key", STR_IN, Kind::Str),
    ("map_beg", STR_IN, Kind::Str),
    ("map_beg_int", STR_IN, Kind::Int),
    ("map_beg_ip", STR_IN, Kind::Ip),
    ("map_beg_key", STR_IN, Kind::Str),
    ("map_sub", STR_IN, Kind::Str),
    ("map_sub_int", STR_IN, Kind::Int),
    ("map_sub_ip", STR_IN, Kind::Ip),
    ("map_sub_key", STR_IN, Kind::Str),
    ("map_dir", STR_IN, Kind::Str),
    ("map_dir_int", STR_IN, Kind::Int),
    ("map_dir_ip", STR_IN, Kind::Ip),
    ("map_dir_key", STR_IN, Kind::Str),
    ("map_dom", STR_IN, Kind::Str),
    ("map_dom_int", STR_IN, Kind::Int),
    ("map_dom_ip", STR_IN, Kind::Ip),
    ("map_dom_key", STR_IN, Kind::Str),
    ("map_end", STR_IN, Kind::Str),
    ("map_end_int", STR_IN, Kind::Int),
    ("map_end_ip", STR_IN, Kind::Ip),
    ("map_end_key", STR_IN, Kind::Str),
    ("map_reg", STR_IN, Kind::Str),
    ("map_reg_int", STR_IN, Kind::Int),
    ("map_reg_ip", STR_IN, Kind::Ip),
    ("map_reg_key", STR_IN, Kind::Str),
    ("map_regm", STR_IN, Kind::Str),
    ("map_int", INT_OUT_IN, Kind::Str),
    ("map_int_int", INT_OUT_IN, Kind::Int),
    ("map_int_ip", INT_OUT_IN, Kind::Ip),
    ("map_int_key", INT_OUT_IN, Kind::Str),
    ("map_ip", IP_IN, Kind::Str),
    ("map_ip_int", IP_IN, Kind::Int),
    ("map_ip_ip", IP_IN, Kind::Ip),
    ("map_ip_key", IP_IN, Kind::Str),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn var_names() {
        assert!(is_var_name("txn.x"));
        assert!(is_var_name("req.score1"));
        assert!(!is_var_name("example.com"));
        assert!(!is_var_name("txn."));
    }

    #[test]
    fn xxh_empty_vectors() {
        assert_eq!(xxh32(b"", 0), 0x02CC_5D05);
        assert_eq!(xxh64(b"", 0), 0xEF46_DB37_51D8_E999);
    }
}
