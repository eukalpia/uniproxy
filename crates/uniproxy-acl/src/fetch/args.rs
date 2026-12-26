//! Config-time argument checks for fetches.
//!
//! [`check_args`] runs once per use in a configuration, before any request is seen. It
//! checks the argument count against [`ArgSpec`], then each argument's type and its literal
//! syntax (for example `bin(hex)` or `url_param`'s flag). Runtime fetches still return `None`
//! for shapes they do not understand, so they never panic even when called without checks.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::conv::PrepEnv;
use crate::fetch::{ArgSpec, FetchDef};
use crate::sample::Arg;

/// Why a fetch call was rejected at config load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArgError {
    /// Wrong number of arguments.
    Count {
        fetch: &'static str,
        min: u8,
        max: u8,
        got: usize,
    },
    /// Argument `index` (1-based) has the wrong type; `expected` says what is needed.
    Type {
        fetch: &'static str,
        index: usize,
        expected: &'static str,
    },
    /// Argument `index` has the right type but a value that is not allowed.
    Invalid {
        fetch: &'static str,
        index: usize,
        reason: String,
    },
}

impl fmt::Display for ArgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ArgError::Count {
                fetch,
                min,
                max,
                got,
            } => {
                if min == max {
                    write!(f, "{fetch}: takes {min} argument(s), got {got}")
                } else {
                    write!(f, "{fetch}: takes {min} to {max} arguments, got {got}")
                }
            }
            ArgError::Type {
                fetch,
                index,
                expected,
            } => {
                write!(f, "{fetch}: argument {index} must be {expected}")
            }
            ArgError::Invalid {
                fetch,
                index,
                reason,
            } => {
                write!(f, "{fetch}: argument {index}: {reason}")
            }
        }
    }
}

impl std::error::Error for ArgError {}

/// Expected shape of one positional argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slot {
    /// Any string, including an empty one.
    Str,
    /// A non-empty string.
    Name,
    /// A string whose first byte is used as a separator; must not be empty.
    Delim,
    /// A string of exactly one byte.
    Char,
    Int,
    /// An absolute integer offset, or `+N` / `-N` relative to a previous field (7.3.5).
    Offset,
    /// A non-zero integer (header occurrence).
    Occ,
    /// The name of a stick table.
    Table,
    /// The name of a frontend.
    Frontend,
    /// The name of a backend.
    Backend,
    /// `[<backend>/]<server>`
    Server,
    /// A counter of `track-sc`: 0 to 99.
    Counter,
    /// The index of a general purpose counter or tag.
    Index,
    /// The type of a field in a PROXY header: a number or its name.
    HeaderField,
    /// One of the listed strings.
    Choice(&'static [&'static str]),
}

/// Argument shapes by fetch name, one slot per positional argument (so the length is the
/// maximum argument count). Names not listed take no arguments.
fn slots(name: &str) -> &'static [Slot] {
    use Slot::*;
    match name {
        "int" => &[Int],
        "acl" => &[Str; 12],
        "str" | "bool" | "ipv4" | "ipv6" | "bin" | "meth" => &[Str],
        "var" => &[Name, Str],
        "date" => &[Int, Choice(&["s", "ms", "us"])],
        "accept_date" | "request_date" => &[Choice(&["s", "ms", "us"])],
        "fc_rtt" | "fc_rttvar" | "bc_rtt" | "bc_rttvar" => &[Choice(&["ms", "us"])],
        "rand" | "uuid" => &[Int],
        "env" => &[Name],
        "fe_conn" | "fe_req_rate" | "fe_sess_rate" => &[Frontend],
        "be_conn" | "be_conn_free" | "be_sess_rate" | "nbsrv" | "avg_queue" | "queue" | "connslots" => &[Backend],
        "srv_conn" | "srv_conn_free" | "srv_queue" | "srv_sess_rate" | "srv_uweight" | "srv_is_up" | "srv_iweight" | "srv_weight" => &[Server],
        "http_auth" | "http_auth_group" | "http_auth_bearer" => &[Name],
        "table_cnt" | "table_avl" => &[Table],
        "sc_key" => &[Counter],
        "sc_get_gpc" | "sc_get_gpt" | "sc_gpc_rate" | "sc_inc_gpc" | "sc_clr_gpc" => &[Index, Counter, Table],
        "src_get_gpc" | "src_get_gpt" | "src_gpc_rate" | "src_inc_gpc" | "src_clr_gpc" => &[Index, Table],
        "src_port" | "src_is_local" => &[],
        n if n.starts_with("src_") => &[Table],
        n if n.starts_with("sc_") => &[Counter, Table],
        "sc0_key" | "sc1_key" | "sc2_key" => &[],
        n if n.starts_with("sc0_") || n.starts_with("sc1_") || n.starts_with("sc2_") => &[Table],
        "query" => &[Choice(&["with_qm"])],
        "url_param" | "urlp" | "urlp_val" => &[Str, Char, Choice(&["i"])],
        "req.body_param" => &[Str, Choice(&["i"])],
        "hdr" | "req.hdr" | "hdr_val" | "req.hdr_val" | "fhdr" | "req.fhdr" | "res.hdr"
        | "shdr" | "res.hdr_val" | "shdr_val" | "res.fhdr" | "hdr_ip" | "req.hdr_ip" | "res.hdr_ip"
        | "shdr_ip" => &[Name, Occ],
        "hdr_cnt" | "req.hdr_cnt" | "req.fhdr_cnt" | "res.hdr_cnt" | "shdr_cnt"
        | "res.fhdr_cnt" => &[Name],
        "capture.req.hdr" | "capture.res.hdr" => &[Int],
        "req.hdr_names" | "res.hdr_names" => &[Delim],
        "cookie" | "req.cook" | "cook" | "res.cook" | "scook" | "set-cookie" | "req.cook_cnt" | "cook_cnt"
        | "req.cook_val" | "cook_val" | "res.cook_cnt" | "scook_cnt" | "res.cook_val"
        | "scook_val" => &[Name],
        "req.cook_names" | "res.cook_names" => &[Delim],
        "req.payload" | "payload" | "res.payload" => &[Int, Int],
        "req.payload_lv" | "payload_lv" | "res.payload_lv" => &[Int, Int, Offset],
        "distcc_body" | "distcc_param" => &[Str, Int],
        "req.rdp_cookie" | "rdp_cookie" | "req.rdp_cookie_cnt" | "rdp_cookie_cnt" => &[Name],
        "ssl_c_s_dn" | "ssl_c_i_dn" | "ssl_c_r_dn" | "ssl_f_s_dn" | "ssl_f_i_dn" | "ssl_s_s_dn" | "ssl_s_i_dn" => {
            &[Str, Int, Choice(&["", "rfc2253"])]
        }
        "ssl_fc_cipherlist_bin" | "ssl_fc_cipherlist_hex" | "ssl_fc_cipherlist_str" | "ssl_fc_eclist_bin"
        | "ssl_fc_extlist_bin" | "ssl_fc_sigalgs_bin" | "ssl_fc_supported_versions_bin" => &[Int],
        "ssl_c_policies" => &[Str],
        "fc_pp_tlv" => &[HeaderField],
        _ => &[],
    }
}

/// Whether the first argument of the fetch `name` is a stick table, and has to be there.
pub(crate) fn takes_table(name: &str) -> bool {
    let needs = |def: &FetchDef| matches!(def.args, ArgSpec::Some { min: 1.., .. });
    super::lookup(name).is_some_and(needs) && slots(name).first() == Some(&Slot::Table)
}

/// Checks `args` against the shape of `def`. `Ok` means the fetch may be evaluated with them.
pub fn check_args(def: &FetchDef, args: &[Arg]) -> Result<(), ArgError> {
    let fetch = def.name;
    let (min, max) = match def.args {
        ArgSpec::None => (0, 0),
        ArgSpec::Some { min, max } => (min, max),
    };
    if args.len() < usize::from(min) || args.len() > usize::from(max) {
        return Err(ArgError::Count {
            fetch,
            min,
            max,
            got: args.len(),
        });
    }
    for (position, arg) in args.iter().enumerate() {
        let index = position + 1;
        let slot = slots(fetch).get(position).copied().ok_or(ArgError::Count {
            fetch,
            min,
            max,
            got: args.len(),
        })?;
        check_slot(fetch, index, slot, arg)?;
    }
    check_values(fetch, args)
}

/// Checks that what the arguments of `def` name is there.
pub(crate) fn check_names(def: &FetchDef, args: &[Arg], env: &PrepEnv<'_>) -> Result<(), String> {
    if env.no_environment && def.name == "env" {
        return Err("env() is for the configuration only".into());
    }
    slots(def.name).iter().zip(args).try_for_each(|(slot, arg)| match (slot, arg) {
        (Slot::Table, Arg::Str(name)) => env.check_table(name),
        (Slot::Frontend, Arg::Str(name)) => env.names.map_or(Ok(()), |n| n.check_frontend(name)),
        (Slot::Backend, Arg::Str(name)) => env.names.map_or(Ok(()), |n| n.check_backend(name)),
        (Slot::Server, Arg::Str(name)) => env.names.map_or(Ok(()), |n| n.check_server(name)),
        _ => Ok(()),
    })
}

fn check_slot(fetch: &'static str, index: usize, slot: Slot, arg: &Arg) -> Result<(), ArgError> {
    let type_error = |expected| ArgError::Type {
        fetch,
        index,
        expected,
    };
    let invalid = |reason: &str| ArgError::Invalid {
        fetch,
        index,
        reason: reason.to_string(),
    };
    match (slot, arg) {
        (Slot::Str, Arg::Str(_)) => Ok(()),
        (Slot::Name | Slot::Table | Slot::Frontend | Slot::Backend | Slot::Server, Arg::Str(s)) if !s.is_empty() => Ok(()),
        (Slot::Name | Slot::Table | Slot::Frontend | Slot::Backend | Slot::Server, Arg::Str(_)) => Err(invalid("must not be empty")),
        (Slot::Delim, Arg::Str(s)) if !s.is_empty() => Ok(()),
        (Slot::Delim, Arg::Str(_)) => Err(invalid("the delimiter must not be empty")),
        (Slot::Char, Arg::Str(s)) if s.len() == 1 => Ok(()),
        (Slot::Char, Arg::Str(_)) => Err(invalid("the delimiter must be exactly one character")),
        (Slot::Int, Arg::Int(_)) => Ok(()),
        (Slot::Offset, Arg::Int(_)) => Ok(()),
        (Slot::Offset, Arg::Str(s)) if is_relative_offset(s) => Ok(()),
        (Slot::Offset, Arg::Str(_)) => Err(invalid("must be an offset, or +N / -N")),
        (Slot::Offset, _) => Err(type_error("an integer or a relative offset")),
        (Slot::Occ, Arg::Int(0)) => Err(invalid("the occurrence must not be 0")),
        (Slot::Occ, Arg::Int(_)) => Ok(()),
        (Slot::Choice(allowed), Arg::Str(s)) => {
            if allowed.contains(&s.as_str()) {
                Ok(())
            } else {
                Err(invalid(&format!("must be one of: {}", allowed.join(", "))))
            }
        }
        (Slot::HeaderField, Arg::Int(0..=255)) => Ok(()),
        (Slot::HeaderField, Arg::Str(s)) if super::announced::type_of(s).is_some() => Ok(()),
        (Slot::HeaderField, _) => Err(invalid("must be 0 to 255 or a name such as SSL or AUTHORITY")),
        (Slot::Counter | Slot::Index, Arg::Int(0..=99)) => Ok(()),
        (Slot::Counter, Arg::Int(_)) => Err(invalid("the counter must be 0 to 99")),
        (Slot::Index, Arg::Int(_)) => Err(invalid("the index must be 0 to 99")),
        (
            Slot::Str | Slot::Name | Slot::Table | Slot::Frontend | Slot::Backend | Slot::Server | Slot::Delim | Slot::Char | Slot::Choice(_),
            _,
        ) => {
            Err(type_error("a string"))
        }
        (Slot::Int | Slot::Occ | Slot::Counter | Slot::Index, _) => Err(type_error("an integer")),
    }
}

/// Literal syntax of the value arguments that the slot shape cannot express.
fn check_values(fetch: &'static str, args: &[Arg]) -> Result<(), ArgError> {
    let text = |i: usize| match args.get(i) {
        Some(Arg::Str(s)) => s.as_str(),
        _ => "",
    };
    let invalid = |index: usize, reason: String| ArgError::Invalid {
        fetch,
        index,
        reason,
    };
    match fetch {
        "req.payload_lv" | "payload_lv" | "res.payload_lv" => match args.get(1) {
            Some(Arg::Int(1..=4)) => Ok(()),
            _ => Err(invalid(1, "the length field must be 1 to 4 bytes".into())),
        },
        "distcc_body" | "distcc_param" if text(0).len() != 4 => Err(invalid(1, "the token must have exactly 4 characters".into())),
        "distcc_body" | "distcc_param" if matches!(args.get(1), Some(Arg::Int(..0))) => Err(invalid(2, "the occurrence must not be negative".into())),
        "bool" => match text(0) {
            "true" | "false" | "1" | "0" => Ok(()),
            _ => Err(invalid(1, "must be one of: true, false, 1, 0".into())),
        },
        "bin" => {
            let hex = text(0);
            if hex.len() % 2 != 0 {
                Err(invalid(
                    1,
                    "hexadecimal text must have an even length".into(),
                ))
            } else if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                Err(invalid(
                    1,
                    "contains a character that is not a hexadecimal digit".into(),
                ))
            } else {
                Ok(())
            }
        }
        "ipv4" => text(0)
            .parse::<Ipv4Addr>()
            .map(|_| ())
            .map_err(|_| invalid(1, format!("`{}` is not an IPv4 address", text(0)))),
        "ipv6" => text(0)
            .parse::<Ipv6Addr>()
            .map(|_| ())
            .map_err(|_| invalid(1, format!("`{}` is not an IPv6 address", text(0)))),
        "meth" => {
            let m = text(0);
            if !m.is_empty() && m.bytes().all(is_token_byte) {
                Ok(())
            } else {
                Err(invalid(1, "is not a valid method token".into()))
            }
        }
        "rand" => match args.first() {
            None | Some(Arg::Int(1..)) => Ok(()),
            _ => Err(invalid(1, "the range must be a positive integer".into())),
        },
        "uuid" => match args.first() {
            None | Some(Arg::Int(4 | 7)) => Ok(()),
            _ => Err(invalid(1, "the version must be 4 or 7".into())),
        },
        "var" => {
            let name = text(0);
            match name.split_once('.') {
                Some((scope, rest))
                    if matches!(scope, "proc" | "sess" | "txn" | "req" | "res" | "check")
                        && !rest.is_empty() =>
                {
                    Ok(())
                }
                _ => Err(invalid(
                    1,
                    format!("`{name}` must be scope.name, scope one of proc, sess, txn, req, res, check"),
                )),
            }
        }
        _ => Ok(()),
    }
}

/// `+N` or `-N` with N a decimal number (the relative offsets of `payload_lv`).
fn is_relative_offset(s: &str) -> bool {
    let digits = s.strip_prefix(['+', '-']).unwrap_or("");
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

/// RFC 9110 `token` characters, used for methods.
fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fetch::table;

    #[test]
    fn every_table_entry_has_one_slot_per_allowed_argument() {
        for def in table() {
            let slots = slots(def.name).len();
            match def.args {
                ArgSpec::None => assert_eq!(slots, 0, "{} takes no arguments", def.name),
                ArgSpec::Some { max, .. } => {
                    assert_eq!(
                        slots,
                        usize::from(max),
                        "{}: slots must match max",
                        def.name
                    )
                }
            }
        }
    }
}
