//! Sample fetches (HAProxy 7.3.2–7.3.6). Contract shared by the whole crate:
//!
//! ```text
//! pub struct FetchDef { pub name: &'static str, pub args: ArgSpec, pub out: Kind, pub f: FetchFn }
//! pub type FetchFn = for<'c> fn(&'c dyn Ctx, &[Arg]) -> Option<Sample<'c>>;
//! pub fn lookup(name: &str) -> Option<&'static FetchDef>;   // exact name, e.g. "hdr", "req.hdr"
//! ```
//!
//! Every fetch is a pure function of the context and its parsed arguments. Results borrow
//! from the context where the bytes already exist; only computed values (`base`, `bin(..)`,
//! `uuid`, `req.hdr_names`, ...) allocate. [`check_args`] validates arguments at config load.
//!
//! # Semantics (where the doc is ambiguous, this is what is implemented)
//!
//! - Headers: `hdr` / `req.hdr` / `res.hdr` split values on commas and trim OWS around each
//!   part. `fhdr` / `res.fhdr` keep the whole line. Occurrences count parts (`hdr`) or lines
//!   (`fhdr`): `1` is the first, `-1` the last, no argument means the last. `0` is rejected
//!   at config load. `hdr_cnt` counts parts, `fhdr_cnt` lines. Names match ASCII
//!   case-insensitively. `fhdr` (no `req.` prefix) is an alias of `req.fhdr`.
//! - Cookies: `req.cook` reads every `;`-separated pair of every `Cookie` header. A named
//!   lookup returns the last match, an unnamed one the first pair. `res.cook` reads only the
//!   first segment of each `Set-Cookie`. Values are returned raw, quotes included.
//! - `url_param`: starts after `?` or the delimiter (default `&`), ends before `&`, `;` or the
//!   delimiter. The name is case-sensitive unless the `i` flag is given. Values are not decoded.
//! - `path`, `pathq`, `query`, `url_ip`, `url_port` work on absolute-form targets as well.
//!   `path` and `pathq` fail for `*` and authority-form. `base` uses the `Host` header only.
//! - `base32` / `url32` use SDBM plus an avalanche step (see `fetch/hash.rs`).
//! - `src_is_local` / `dst_is_local` ask the kernel whether the address is one of this machine.
//! - `ssl_c_*` read the verified client certificate (`Ctx::ssl_client_cert`, DER). They
//!   follow HAProxy's text rules (see `fetch/cert.rs`): `ssl_c_s_dn` / `ssl_c_i_dn` print
//!   `/sn=value` raw in the default form, RFC 2253 escaped for `rfc2253`. `ssl_c_err`,
//!   `ssl_c_ca_err` and `ssl_c_ca_err_depth` are always 0 on TLS, since a failed verification
//!   aborts the handshake here.
//! - Counters (`fe_conn`, `be_conn(x)`, `srv_conn(b/s)`, ...) are read through
//!   [`crate::ctx::Ctx::counter`] by HAProxy's fetch name; the argument is passed verbatim.
//! - `rand` and `uuid` are not cryptographic (see `fetch/misc.rs`). `date` reads the system
//!   clock, because `Ctx` has no clock.
//! - `http_auth_type`, `http_auth_user` and `http_auth_pass` fail unless the first
//!   `Authorization` header is a valid Basic credential containing a colon. Passwords are
//!   returned to the caller only; nothing here logs them.
//!
//! Everything in sections 7.3.2–7.3.6 that is not here is listed in [`NOT_IMPLEMENTED`]
//! with the reason.

mod announced;
mod args;
mod before_request;
mod buffer;
mod cert;
mod conn;
mod distcc;
mod facts;
mod hash;
mod hello;
mod http;
mod http_bearer;
mod http_capture;
mod http_dump;
mod http_ip;
mod keys;
mod misc;
mod not_impl;
mod parse;
mod path;
mod process;
mod stick;
mod suite_names;
mod timer;
mod wants;

pub(crate) use args::takes_table;
pub use args::{ArgError, check_args};
pub use before_request::before_any_request;
pub use misc::uuid_v7;
pub use process::{Process, process_ids, set_master_id, set_process, set_worker_id};
pub(crate) use args::check_names;
pub use not_impl::NOT_IMPLEMENTED;
pub use wants::{Wanted, want_chains, wanted};

/// A fact that is bytes the context holds (a hello, a chain, a name), borrowed from it.
pub(crate) fn bytes_fact(ctx: &dyn Ctx, which: crate::fact::Fact) -> Option<&[u8]> {
    match ctx.fact(which)? {
        Sample::Bin(Cow::Borrowed(b)) | Sample::Str(Cow::Borrowed(b)) => Some(b),
        _ => None,
    }
}
pub(crate) use wants::note;

use std::borrow::Cow;

use crate::ctx::Ctx;
use crate::sample::{Arg, Kind, Sample};

/// Argument shape of a fetch or converter, checked at config load.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgSpec {
    None,
    /// Up to `max` arguments; the first `min` are required.
    Some {
        min: u8,
        max: u8,
    },
}

pub type FetchFn = for<'c> fn(&'c dyn Ctx, &[Arg]) -> Option<Sample<'c>>;

/// Calls `f` on every value a multi-valued fetch yields, stopping at the first `true`.
/// Returns whether some call returned `true`.
pub type EachFn = for<'c> fn(&'c dyn Ctx, &[Arg], &mut dyn FnMut(Sample<'c>) -> bool) -> bool;

/// Whether a fetch's answer can still change while the raw buffer is being filled (7.3.5).
///
/// Only meaningful with [`Ctx::payload_may_change`]. HAProxy marks such samples with
/// `SMP_F_MAY_CHANGE`; here the condition layer reads this instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Volatility {
    /// The answer does not depend on buffered bytes that may still arrive.
    Stable,
    /// Absent while the bytes are incomplete. Once present, the value is final (`payload(0,4)`).
    Partial,
    /// The value itself grows with the buffer, so it can change even when present (`req.len`).
    Growing,
}

#[derive(Clone, Copy)]
pub struct FetchDef {
    pub name: &'static str,
    pub args: ArgSpec,
    pub out: Kind,
    pub f: FetchFn,
    /// Multi-valued fetches (`hdr`, `fhdr`, `cook`, ...): in an ACL they are matched against
    /// every value until one matches, as HAProxy does (7.3.6 "When used from an ACL, all
    /// occurrences are iterated over"). `None` for single-valued fetches.
    pub each: Option<EachFn>,
}

impl FetchDef {
    /// Whether it is about the server or the connection to it, when no argument names another one.
    pub fn of_server(&self) -> bool {
        const SERVER: &[&str] = &["bs.id", "srv_id", "srv_name", "srv_is_up", "srv_iweight", "srv_weight"];
        SERVER.contains(&self.name) || ["bc_", "bc.", "ssl_bc", "ssl_s_"].iter().any(|p| self.name.starts_with(p))
    }

    /// Whether it reads the response, or what is known by then, and so has no value before there
    /// is one.
    pub fn of_response(&self) -> bool {
        let n = self.name;
        const LATER: &[&str] = &["req.timer.queue", "req.bytes_out", "txn.status", "server_status", "txn.conn_retries", "txn.redispatched", "bs.aborted", "bs.rst_code"];
        if self.of_server() || LATER.contains(&n) {
            return true;
        }
        matches!(n, "status" | "set-cookie" | "rep_ssl_hello_type" | "resp_ver") || ["res.", "capture.res.", "shdr", "scook"].iter().any(|p| n.starts_with(p))
    }
}

impl FetchDef {
    /// Whether it reads the headers, a body or the bytes of a connection, which are gone once the
    /// answer is sent. `req.ver`, the timers and the captures stay.
    pub fn of_message(&self) -> bool {
        const PARTS: &[&str] = &[
            "distcc_", "req.", "req_len", "req_ssl", "res.", "rep_ssl", "payload", "hdr", "fhdr", "shdr", "cook", "scook", "set-cookie", "base", "url32", "http_auth",
            "rdp_cookie",
        ];
        let stays = ["req.ver", "req.proto_http"].contains(&self.name) || self.name.contains(".timer.") || facts::stays(self.name);
        !stays && PARTS.iter().any(|p| self.name.starts_with(p))
    }
}

/// Finds a fetch by its exact HAProxy name.
pub fn lookup(name: &str) -> Option<&'static FetchDef> {
    ALL.iter().find(|d| d.name == name)
}

/// The main table, the facts, and the generated stick-counter fetches.
static ALL: std::sync::LazyLock<Vec<FetchDef>> =
    std::sync::LazyLock::new(|| TABLE.iter().chain(facts::FACTS).chain(stick::tables()).copied().collect());

/// How the answer of `def` with `args` depends on buffered bytes that may still arrive (7.3.5).
///
/// Kept beside the table rather than in [`FetchDef`], so that the struct keeps its shape for
/// the crates that build it. Fetches not listed here are [`Volatility::Stable`].
pub fn volatility(def: &FetchDef, args: &[Arg]) -> Volatility {
    match def.name {
        "req.len" | "req_len" | "res.len" => Volatility::Growing,
        "distcc_body" => Volatility::Growing,
        "req.payload" | "payload" | "res.payload" => buffer::payload_window(args),
        "distcc_param" | "req.payload_lv" | "payload_lv" | "res.payload_lv" | "req.ssl_sni" | "req_ssl_sni"
        | "req.ssl_ver" | "req_ssl_ver" | "req.ssl_hello_type" | "req_ssl_hello_type"
        | "req.ssl_alpn" | "req.ssl_ec_ext" | "req.ssl_st_ext" | "req.ssl_cipherlist"
        | "req.ssl_supported_groups" | "req.ssl_sigalgs" | "req.ssl_keyshare_groups" | "res.ssl_hello_type"
        | "rep_ssl_hello_type" | "req.proto_http" | "req_proto_http" | "req.rdp_cookie" | "rdp_cookie" | "req.rdp_cookie_cnt" | "rdp_cookie_cnt" | "wait_end" => Volatility::Partial,
        _ => Volatility::Stable,
    }
}

/// Every fetch in the table, in table order.
pub fn table() -> &'static [FetchDef] {
    &ALL
}

fn unresolved_acl<'c>(_: &'c dyn Ctx, _: &[Arg]) -> Option<Sample<'c>> {
    None
}

macro_rules! fetch {
    ($name:literal, $args:expr, $out:ident, $f:path) => {
        FetchDef {
            name: $name,
            args: $args,
            out: Kind::$out,
            f: $f,
            each: None,
        }
    };
    ($name:literal, $args:expr, $out:ident, $f:path, each $e:path) => {
        FetchDef {
            name: $name,
            args: $args,
            out: Kind::$out,
            f: $f,
            each: Some($e),
        }
    };
}

const NONE: ArgSpec = ArgSpec::None;

const fn upto(min: u8, max: u8) -> ArgSpec {
    ArgSpec::Some { min, max }
}

static TABLE: &[FetchDef] = &[
    // Internal states and constants (7.3.2).
    fetch!("always_true", NONE, Bool, misc::always_true),
    fetch!("always_false", NONE, Bool, misc::always_false),
    fetch!("int", upto(1, 1), Int, misc::int),
    fetch!("str", upto(1, 1), Str, misc::str_const),
    fetch!("bool", upto(1, 1), Bool, misc::bool_const),
    fetch!("ipv4", upto(1, 1), Ip, misc::ipv4),
    fetch!("ipv6", upto(1, 1), Ip, misc::ipv6),
    fetch!("bin", upto(1, 1), Bin, misc::bin),
    fetch!("meth", upto(1, 1), Str, misc::meth),
    fetch!("var", upto(1, 2), Str, misc::var),
    fetch!("date", upto(0, 2), Int, misc::date),
    fetch!("accept_date", upto(0, 1), Int, timer::accept_date),
    fetch!("request_date", upto(0, 1), Int, timer::request_date),
    fetch!("fc.timer.handshake", NONE, Int, timer::handshake),
    fetch!("fc.timer.total", NONE, Int, timer::total),
    fetch!("bc.timer.connect", NONE, Int, timer::connect),
    fetch!("req.timer.idle", NONE, Int, timer::idle),
    fetch!("req.timer.hdr", NONE, Int, timer::header),
    fetch!("req.timer.tq", NONE, Int, timer::request),
    fetch!("req.timer.queue", NONE, Int, timer::queue),
    fetch!("res.timer.hdr", NONE, Int, timer::response),
    fetch!("res.timer.data", NONE, Int, timer::data),
    fetch!("txn.id32", NONE, Int, timer::id32),
    fetch!("txn.timer.total", NONE, Int, timer::active),
    fetch!("txn.timer.user", NONE, Int, timer::user),
    fetch!("date_us", NONE, Int, misc::date_us),
    fetch!("rand", upto(0, 1), Int, misc::rand),
    fetch!("uuid", upto(0, 1), Str, misc::uuid),
    fetch!("wait_end", NONE, Bool, misc::wait_end),
    fetch!("pid", NONE, Int, misc::pid),
    fetch!("env", upto(1, 1), Str, misc::env),
    fetch!("thread", NONE, Int, conn::thread),
    fetch!("act_conn", NONE, Int, conn::act_conn),
    fetch!("fe_conn", upto(0, 1), Int, conn::fe_conn),
    fetch!("fe_req_rate", upto(0, 1), Int, conn::fe_req_rate),
    fetch!("fe_sess_rate", upto(0, 1), Int, conn::fe_sess_rate),
    fetch!("be_conn", upto(0, 1), Int, conn::be_conn),
    fetch!("be_conn_free", upto(0, 1), Int, conn::be_conn_free),
    fetch!("be_sess_rate", upto(0, 1), Int, conn::be_sess_rate),
    fetch!("nbsrv", upto(0, 1), Int, conn::nbsrv),
    fetch!("avg_queue", upto(0, 1), Int, conn::avg_queue),
    fetch!("queue", upto(0, 1), Int, conn::queue),
    fetch!("connslots", upto(0, 1), Int, conn::connslots),
    fetch!("srv_sess_rate", upto(1, 1), Int, conn::srv_sess_rate),
    fetch!("srv_uweight", upto(1, 1), Int, conn::srv_uweight),
    fetch!("srv_conn", upto(1, 1), Int, conn::srv_conn),
    fetch!("srv_conn_free", upto(1, 1), Int, conn::srv_conn_free),
    fetch!("srv_queue", upto(1, 1), Int, conn::srv_queue),
    fetch!("proc", NONE, Int, process::proc),
    fetch!("tgroup", NONE, Int, process::tgroup),
    fetch!("h2_enabled", NONE, Bool, process::h2_enabled),
    fetch!("quic_enabled", NONE, Bool, process::quic_enabled),
    fetch!("prio_class", NONE, Int, process::prio_class),
    fetch!("prio_offset", NONE, Int, process::prio_offset),
    fetch!("hostname", NONE, Str, process::hostname),
    fetch!("worker_id", NONE, Str, process::worker_id),
    fetch!("master_id", NONE, Str, process::master_id),
    fetch!("uptime", NONE, Int, process::uptime),
    fetch!("stopping", NONE, Bool, process::stopping),
    // Layer 4 (7.3.3).
    fetch!("src", NONE, Ip, conn::src),
    fetch!("src_port", NONE, Int, conn::src_port),
    fetch!("src_is_local", NONE, Bool, conn::src_is_local),
    fetch!("dst", NONE, Ip, conn::dst),
    fetch!("dst_port", NONE, Int, conn::dst_port),
    fetch!("dst_is_local", NONE, Bool, conn::dst_is_local),
    fetch!("dst_conn", NONE, Int, conn::dst_conn),
    fetch!("fc_src", NONE, Ip, conn::fc_src),
    fetch!("fc_src_port", NONE, Int, conn::fc_src_port),
    fetch!("fc_src_is_local", NONE, Bool, conn::fc_src_is_local),
    fetch!("fc_dst", NONE, Ip, conn::fc_dst),
    fetch!("fc_dst_port", NONE, Int, conn::fc_dst_port),
    fetch!("fc_dst_is_local", NONE, Bool, conn::fc_dst_is_local),
    fetch!("fc_http_major", NONE, Int, conn::fc_http_major),
    fetch!("fc_rtt", upto(0, 1), Int, path::fc_rtt),
    fetch!("fc_rttvar", upto(0, 1), Int, path::fc_rttvar),
    fetch!("fc_unacked", NONE, Int, path::fc_unacked),
    fetch!("fc_sacked", NONE, Int, path::fc_sacked),
    fetch!("fc_lost", NONE, Int, path::fc_lost),
    fetch!("fc_retrans", NONE, Int, path::fc_retrans),
    fetch!("fc_fackets", NONE, Int, path::fc_fackets),
    fetch!("fc_reordering", NONE, Int, path::fc_reordering),
    fetch!("fc_saved_syn", NONE, Bin, path::fc_saved_syn),
    fetch!("fc_err", NONE, Int, conn::fc_err),
    fetch!("fc_err_name", NONE, Str, conn::fc_err_name),
    fetch!("fc_err_str", NONE, Str, conn::fc_err_str),
    fetch!("fc_rcvd_proxy", NONE, Bool, conn::fc_rcvd_proxy),
    fetch!("fc_pp_tlv", upto(1, 1), Str, announced::fc_pp_tlv),
    fetch!("fc_settings_streams_limit", NONE, Int, conn::fc_settings_streams_limit),
    fetch!("fc_nb_streams", NONE, Int, conn::fc_nb_streams),
    fetch!("fc_glitches", NONE, Int, conn::fc_glitches),
    // Backend connection and server of the response (7.3.3).
    fetch!("bc_dst", NONE, Ip, conn::bc_dst),
    fetch!("bc_dst_port", NONE, Int, conn::bc_dst_port),
    fetch!("bc_src", NONE, Ip, conn::bc_src),
    fetch!("bc_src_port", NONE, Int, conn::bc_src_port),
    fetch!("bc_http_major", NONE, Int, conn::bc_http_major),
    fetch!("bc_rtt", upto(0, 1), Int, path::bc_rtt),
    fetch!("bc_rttvar", upto(0, 1), Int, path::bc_rttvar),
    fetch!("bc_settings_streams_limit", NONE, Int, conn::bc_settings_streams_limit),
    fetch!("bc_nb_streams", NONE, Int, conn::bc_nb_streams),
    fetch!("bc_glitches", NONE, Int, conn::bc_glitches),
    fetch!("bc_reused", NONE, Bool, conn::bc_reused),
    fetch!("bc_err", NONE, Int, conn::bc_err),
    fetch!("bc_err_name", NONE, Str, conn::bc_err_name),
    fetch!("bc_err_str", NONE, Str, conn::bc_err_str),
    fetch!("srv_id", NONE, Int, conn::srv_id),
    fetch!("srv_is_up", upto(0, 1), Bool, conn::srv_is_up),
    fetch!("srv_iweight", upto(0, 1), Int, conn::srv_iweight),
    fetch!("srv_weight", upto(0, 1), Int, conn::srv_weight),
    fetch!("capture.res.ver", NONE, Str, facts::response_version),
    fetch!("res.comp", NONE, Bool, facts::compressed),
    // Layer 5 / TLS (7.3.4).
    fetch!("ssl_fc", NONE, Bool, conn::ssl_fc),
    fetch!("ssl_c_used", NONE, Bool, conn::ssl_c_used),
    fetch!("ssl_c_verify", NONE, Int, conn::ssl_c_verify),
    fetch!("ssl_c_der", NONE, Bin, conn::ssl_c_der),
    // Client certificate fields (7.3.4), read from the verified leaf (see fetch/cert.rs).
    fetch!("ssl_c_s_dn", upto(0, 3), Str, cert::s_dn),
    fetch!("ssl_c_i_dn", upto(0, 3), Str, cert::i_dn),
    fetch!("ssl_c_serial", NONE, Bin, cert::serial),
    fetch!("ssl_c_sha1", NONE, Bin, cert::sha1),
    fetch!("ssl_c_notbefore", NONE, Str, cert::notbefore),
    fetch!("ssl_c_notafter", NONE, Str, cert::notafter),
    fetch!("ssl_c_version", NONE, Int, cert::version),
    fetch!("ssl_c_sig_alg", NONE, Str, cert::sig_alg),
    fetch!("ssl_c_key_alg", NONE, Str, cert::key_alg),
    fetch!("ssl_c_san", NONE, Str, cert::san),
    fetch!("ssl_c_err", NONE, Int, conn::ssl_c_err),
    fetch!("ssl_c_ca_err", NONE, Int, conn::ssl_c_ca_err),
    fetch!("ssl_c_ca_err_depth", NONE, Int, conn::ssl_c_ca_err_depth),
    fetch!("ssl_c_policies", upto(0, 1), Str, cert::policies),
    // The chains (7.3.4): the client's as sent, the root CA of the client's, the server's as sent.
    fetch!("ssl_c_chain_der", NONE, Bin, cert::chain::client),
    fetch!("ssl_c_r_dn", upto(0, 3), Str, cert::chain::root_dn),
    fetch!("ssl_s_chain_der", NONE, Bin, cert::chain::server),
    // Certificate the backend server presented (7.3.4), read from its first certificate.
    fetch!("ssl_s_der", NONE, Bin, cert::server::der),
    fetch!("ssl_s_i_dn", upto(0, 3), Str, cert::server::i_dn),
    fetch!("ssl_s_s_dn", upto(0, 3), Str, cert::server::s_dn),
    fetch!("ssl_s_key_alg", NONE, Str, cert::server::key_alg),
    fetch!("ssl_s_notafter", NONE, Str, cert::server::notafter),
    fetch!("ssl_s_notbefore", NONE, Str, cert::server::notbefore),
    fetch!("ssl_s_serial", NONE, Bin, cert::server::serial),
    fetch!("ssl_s_sha1", NONE, Bin, cert::server::sha1),
    fetch!("ssl_s_sig_alg", NONE, Str, cert::server::sig_alg),
    fetch!("ssl_s_version", NONE, Int, cert::server::version),
    // The name of the front certificate, and the SNI sent to the backend (7.3.4).
    fetch!("ssl_fc_crtname", NONE, Str, conn::ssl_fc_crtname),
    fetch!("ssl_bc_sni", NONE, Str, conn::ssl_bc_sni),
    fetch!("ssl_fc_client_random", NONE, Bin, keys::fc_client_random),
    fetch!("ssl_fc_session_key", NONE, Bin, keys::fc_session_key),
    fetch!("ssl_fc_client_early_traffic_secret", NONE, Str, keys::fc_client_early_traffic_secret),
    fetch!("ssl_fc_client_handshake_traffic_secret", NONE, Str, keys::fc_client_handshake_traffic_secret),
    fetch!("ssl_fc_server_handshake_traffic_secret", NONE, Str, keys::fc_server_handshake_traffic_secret),
    fetch!("ssl_fc_client_traffic_secret_0", NONE, Str, keys::fc_client_traffic_secret_0),
    fetch!("ssl_fc_server_traffic_secret_0", NONE, Str, keys::fc_server_traffic_secret_0),
    fetch!("ssl_fc_exporter_secret", NONE, Str, keys::fc_exporter_secret),
    fetch!("ssl_bc_client_random", NONE, Bin, keys::bc_client_random),
    fetch!("ssl_bc_session_key", NONE, Bin, keys::bc_session_key),
    fetch!("ssl_bc_client_early_traffic_secret", NONE, Str, keys::bc_client_early_traffic_secret),
    fetch!("ssl_bc_client_handshake_traffic_secret", NONE, Str, keys::bc_client_handshake_traffic_secret),
    fetch!("ssl_bc_server_handshake_traffic_secret", NONE, Str, keys::bc_server_handshake_traffic_secret),
    fetch!("ssl_bc_client_traffic_secret_0", NONE, Str, keys::bc_client_traffic_secret_0),
    fetch!("ssl_bc_server_traffic_secret_0", NONE, Str, keys::bc_server_traffic_secret_0),
    fetch!("ssl_bc_exporter_secret", NONE, Str, keys::bc_exporter_secret),
    // The ClientHello (7.3.4), as the client sent it. The filter argument drops GREASE values.
    fetch!("ssl_fc_cipherlist_bin", upto(0, 1), Bin, hello::cipherlist_bin),
    fetch!("ssl_fc_cipherlist_hex", upto(0, 1), Str, hello::cipherlist_hex),
    fetch!("ssl_fc_cipherlist_str", upto(0, 1), Str, hello::cipherlist_str),
    fetch!("ssl_fc_cipherlist_xxh", NONE, Int, hello::cipherlist_xxh),
    fetch!("ssl_fc_eclist_bin", upto(0, 1), Bin, hello::eclist_bin),
    fetch!("ssl_fc_ecformats_bin", NONE, Bin, hello::ecformats_bin),
    fetch!("ssl_fc_extlist_bin", upto(0, 1), Bin, hello::extlist_bin),
    fetch!("ssl_fc_sigalgs_bin", upto(0, 1), Bin, hello::sigalgs_bin),
    fetch!("ssl_fc_supported_versions_bin", upto(0, 1), Bin, hello::supported_versions_bin),
    fetch!("ssl_fc_protocol_hello_id", NONE, Int, hello::protocol_hello_id),
    // Certificate the proxy presents on the front connection (7.3.4).
    fetch!("ssl_f_der", NONE, Bin, cert::f_der),
    fetch!("ssl_f_i_dn", upto(0, 3), Str, cert::f_i_dn),
    fetch!("ssl_f_s_dn", upto(0, 3), Str, cert::f_s_dn),
    fetch!("ssl_f_key_alg", NONE, Str, cert::f_key_alg),
    fetch!("ssl_f_notafter", NONE, Str, cert::f_notafter),
    fetch!("ssl_f_notbefore", NONE, Str, cert::f_notbefore),
    fetch!("ssl_f_serial", NONE, Bin, cert::f_serial),
    fetch!("ssl_f_sha1", NONE, Bin, cert::f_sha1),
    fetch!("ssl_f_sig_alg", NONE, Str, cert::f_sig_alg),
    fetch!("ssl_f_version", NONE, Int, cert::f_version),
    fetch!("ssl_fc_sni", NONE, Str, conn::ssl_fc_sni),
    fetch!("ssl_fc_alpn", NONE, Str, conn::ssl_fc_alpn),
    fetch!("ssl_fc_has_sni", NONE, Bool, conn::ssl_fc_has_sni),
    fetch!("ssl_fc_protocol", NONE, Str, conn::ssl_fc_protocol),
    fetch!("ssl_fc_cipher", NONE, Str, conn::ssl_fc_cipher),
    fetch!("ssl_fc_alg_keysize", NONE, Int, conn::ssl_fc_alg_keysize),
    fetch!("ssl_fc_use_keysize", NONE, Int, conn::ssl_fc_use_keysize),
    fetch!("ssl_fc_is_resumed", NONE, Bool, conn::ssl_fc_is_resumed),
    fetch!("ssl_fc_has_crt", NONE, Bool, conn::ssl_fc_has_crt),
    fetch!("ssl_fc_has_early", NONE, Bool, conn::ssl_fc_has_early),
    fetch!("ssl_fc_early_rcvd", NONE, Bool, conn::ssl_fc_early_rcvd),
    fetch!("ssl_fc_curve", NONE, Str, conn::ssl_fc_curve),
    fetch!("ssl_bc_curve", NONE, Str, conn::ssl_bc_curve),
    fetch!("ssl_fc_err", NONE, Int, conn::ssl_fc_err),
    fetch!("ssl_fc_err_str", NONE, Str, conn::ssl_err_str),
    fetch!("ssl_bc_err", NONE, Int, conn::ssl_bc_err),
    fetch!("ssl_bc_err_str", NONE, Str, conn::ssl_err_str),
    // Backend TLS (7.3.4).
    fetch!("ssl_bc", NONE, Bool, conn::ssl_bc),
    fetch!("ssl_bc_protocol", NONE, Str, conn::ssl_bc_protocol),
    fetch!("ssl_bc_cipher", NONE, Str, conn::ssl_bc_cipher),
    fetch!("ssl_bc_alg_keysize", NONE, Int, conn::ssl_bc_alg_keysize),
    fetch!("ssl_bc_use_keysize", NONE, Int, conn::ssl_bc_use_keysize),
    fetch!("ssl_bc_is_resumed", NONE, Bool, conn::ssl_bc_is_resumed),
    fetch!("ssl_bc_alpn", NONE, Str, conn::ssl_bc_alpn),
    // Layer 5/6: raw buffer contents (7.3.5). Their answers depend on bytes still arriving.
    fetch!("req.len", NONE, Int, buffer::req_len),
    fetch!("req_len", NONE, Int, buffer::req_len),
    fetch!("res.len", NONE, Int, buffer::res_len),
    fetch!("req.payload", upto(2, 2), Bin, buffer::req_payload),
    fetch!("payload", upto(2, 2), Bin, buffer::payload),
    fetch!("res.payload", upto(2, 2), Bin, buffer::res_payload),
    fetch!("req.payload_lv", upto(2, 3), Bin, buffer::req_payload_lv),
    fetch!("payload_lv", upto(2, 3), Bin, buffer::payload_lv_of_either),
    fetch!("res.payload_lv", upto(2, 3), Bin, buffer::res_payload_lv),
    fetch!("distcc_body", upto(1, 2), Bin, distcc::body),
    fetch!("distcc_param", upto(1, 2), Int, distcc::param),
    fetch!("req.ssl_sni", NONE, Str, buffer::req_ssl_sni),
    fetch!("req_ssl_sni", NONE, Str, buffer::req_ssl_sni),
    fetch!("req.ssl_ver", NONE, Int, buffer::req_ssl_ver),
    fetch!("req_ssl_ver", NONE, Int, buffer::req_ssl_ver),
    fetch!("req.ssl_hello_type", NONE, Int, buffer::req_ssl_hello_type),
    fetch!("req_ssl_hello_type", NONE, Int, buffer::req_ssl_hello_type),
    fetch!("req.ssl_alpn", NONE, Str, buffer::req_ssl_alpn, each buffer::req_ssl_alpn_each),
    fetch!("req.ssl_ec_ext", NONE, Bool, buffer::req_ssl_ec_ext),
    fetch!("req.ssl_st_ext", NONE, Int, buffer::req_ssl_st_ext),
    fetch!("req.ssl_cipherlist", NONE, Bin, buffer::req_ssl_cipherlist),
    fetch!("req.ssl_supported_groups", NONE, Bin, buffer::req_ssl_supported_groups),
    fetch!("req.ssl_sigalgs", NONE, Bin, buffer::req_ssl_sigalgs),
    fetch!("req.ssl_keyshare_groups", NONE, Bin, buffer::req_ssl_keyshare_groups),
    fetch!("res.ssl_hello_type", NONE, Int, buffer::res_ssl_hello_type),
    fetch!("rep_ssl_hello_type", NONE, Int, buffer::res_ssl_hello_type),
    fetch!("req.rdp_cookie", upto(0, 1), Str, buffer::req_rdp_cookie),
    fetch!("rdp_cookie", upto(0, 1), Str, buffer::req_rdp_cookie),
    fetch!("req.rdp_cookie_cnt", upto(0, 1), Int, buffer::req_rdp_cookie_cnt),
    fetch!("rdp_cookie_cnt", upto(0, 1), Int, buffer::req_rdp_cookie_cnt),
    // HTTP request target (7.3.6).
    fetch!("method", NONE, Str, http::method),
    fetch!("url", NONE, Str, http::url),
    fetch!("path", NONE, Str, http::path),
    fetch!("pathq", NONE, Str, http::pathq),
    fetch!("query", upto(0, 1), Str, http::query),
    fetch!("base", NONE, Str, http::base),
    fetch!("base32", NONE, Int, http::base32),
    fetch!("url32", NONE, Int, http::url32),
    fetch!("url_ip", NONE, Ip, http::url_ip),
    fetch!("url_port", NONE, Int, http::url_port),
    fetch!("url_param", upto(0, 3), Str, http::url_param, each http::url_param_each),
    fetch!("urlp", upto(0, 3), Str, http::url_param, each http::url_param_each),
    fetch!("urlp_val", upto(0, 3), Int, http::urlp_val, each http::urlp_val_each),
    fetch!("req.ver", NONE, Str, http::req_ver),
    fetch!("req.proto_http", NONE, Bool, buffer::req_proto_http),
    fetch!("req_proto_http", NONE, Bool, buffer::req_proto_http),
    // The ACLs that it names are resolved when the expression is compiled (cond/expr.rs).
    fetch!("acl", upto(1, 12), Bool, unresolved_acl),
    fetch!("req_ver", NONE, Str, http::req_ver),
    fetch!("status", NONE, Int, http::status),
    fetch!("unique-id", NONE, Str, http::unique_id),
    fetch!("trace_id", NONE, Str, http::trace_id),
    fetch!("span_id", NONE, Str, http::span_id),
    fetch!("capture.req.method", NONE, Str, http_capture::capture_req_method),
    fetch!("capture.req.uri", NONE, Str, http_capture::capture_req_uri),
    fetch!("capture.req.ver", NONE, Str, http_capture::capture_req_ver),
    fetch!("http_auth_bearer", upto(0, 1), Str, http_bearer::http_auth_bearer),
    fetch!("baseq", NONE, Str, http::baseq),
    fetch!("base32+src", NONE, Bin, http_ip::base32_src),
    fetch!("url32+src", NONE, Bin, http_ip::url32_src),
    fetch!("cookie", upto(0, 1), Str, http::cookie, each http::cookie_each),
    fetch!("hdr_ip", upto(0, 2), Ip, http_ip::req_hdr_ip, each http_ip::req_hdr_ip_each),
    fetch!("req.hdr_ip", upto(0, 2), Ip, http_ip::req_hdr_ip, each http_ip::req_hdr_ip_each),
    fetch!("res.hdr_ip", upto(0, 2), Ip, http_ip::res_hdr_ip, each http_ip::res_hdr_ip_each),
    fetch!("shdr_ip", upto(0, 2), Ip, http_ip::res_hdr_ip, each http_ip::res_hdr_ip_each),
    fetch!("req.hdrs", NONE, Str, http_dump::req_hdrs),
    fetch!("req.hdrs_bin", NONE, Bin, http_dump::req_hdrs_bin),
    fetch!("res.hdrs", NONE, Str, http_dump::res_hdrs),
    fetch!("res.hdrs_bin", NONE, Bin, http_dump::res_hdrs_bin),
    fetch!("capture.req.hdr", upto(1, 1), Str, http::capture_req_hdr),
    fetch!("capture.res.hdr", upto(1, 1), Str, http::capture_res_hdr),
    // Request headers (7.3.6).
    fetch!("hdr", upto(1, 2), Str, http::hdr_by_direction, each http::hdr_by_direction_each),
    fetch!("req.hdr", upto(1, 2), Str, http::req_hdr, each http::req_hdr_each),
    fetch!("hdr_val", upto(1, 2), Int, http::req_hdr_val, each http::req_hdr_val_each),
    fetch!("req.hdr_val", upto(1, 2), Int, http::req_hdr_val, each http::req_hdr_val_each),
    fetch!("hdr_cnt", upto(0, 1), Int, http::req_hdr_cnt),
    fetch!("req.hdr_cnt", upto(0, 1), Int, http::req_hdr_cnt),
    fetch!("fhdr", upto(1, 2), Str, http::fhdr_by_direction, each http::fhdr_by_direction_each),
    fetch!("req.fhdr", upto(1, 2), Str, http::req_fhdr, each http::req_fhdr_each),
    fetch!("req.fhdr_cnt", upto(0, 1), Int, http::req_fhdr_cnt),
    fetch!("req.hdr_names", upto(0, 1), Str, http::req_hdr_names),
    // Response headers (7.3.6).
    fetch!("res.hdr", upto(1, 2), Str, http::res_hdr, each http::res_hdr_each),
    fetch!("shdr", upto(1, 2), Str, http::res_hdr, each http::res_hdr_each),
    fetch!("res.hdr_val", upto(1, 2), Int, http::res_hdr_val, each http::res_hdr_val_each),
    fetch!("shdr_val", upto(1, 2), Int, http::res_hdr_val, each http::res_hdr_val_each),
    fetch!("res.hdr_cnt", upto(0, 1), Int, http::res_hdr_cnt),
    fetch!("shdr_cnt", upto(0, 1), Int, http::res_hdr_cnt),
    fetch!("res.fhdr", upto(1, 2), Str, http::res_fhdr, each http::res_fhdr_each),
    fetch!("res.fhdr_cnt", upto(0, 1), Int, http::res_fhdr_cnt),
    fetch!("res.hdr_names", upto(0, 1), Str, http::res_hdr_names),
    // Request cookies (7.3.6).
    fetch!("req.cook", upto(0, 1), Str, http::req_cook, each http::req_cook_each),
    fetch!("cook", upto(0, 1), Str, http::req_cook, each http::req_cook_each),
    fetch!("req.cook_cnt", upto(0, 1), Int, http::req_cook_cnt),
    fetch!("cook_cnt", upto(0, 1), Int, http::req_cook_cnt),
    fetch!("req.cook_val", upto(0, 1), Int, http::req_cook_val, each http::req_cook_val_each),
    fetch!("cook_val", upto(0, 1), Int, http::req_cook_val, each http::req_cook_val_each),
    fetch!("req.cook_names", upto(0, 1), Str, http::req_cook_names),
    // Response cookies (7.3.6).
    fetch!("res.cook", upto(0, 1), Str, http::res_cook, each http::res_cook_each),
    fetch!("scook", upto(0, 1), Str, http::res_cook, each http::res_cook_each),
    fetch!("set-cookie", upto(0, 1), Str, http::res_cook, each http::res_cook_each),
    fetch!("res.cook_cnt", upto(0, 1), Int, http::res_cook_cnt),
    fetch!("scook_cnt", upto(0, 1), Int, http::res_cook_cnt),
    fetch!("res.cook_val", upto(0, 1), Int, http::res_cook_val, each http::res_cook_val_each),
    fetch!("scook_val", upto(0, 1), Int, http::res_cook_val, each http::res_cook_val_each),
    fetch!("res.cook_names", upto(0, 1), Str, http::res_cook_names),
    // Request body and Basic authentication (7.3.6).
    fetch!("req.body", NONE, Bin, http::req_body),
    fetch!("req.body_len", NONE, Int, http::req_body_len),
    fetch!("req.body_size", NONE, Int, http::req_body_size),
    fetch!("req.body_param", upto(0, 2), Str, http::req_body_param, each http::req_body_param_each),
    fetch!("res.body", NONE, Bin, http::res_body),
    fetch!("res.body_len", NONE, Int, http::res_body_len),
    fetch!("res.body_size", NONE, Int, http::res_body_size),
    fetch!("http_auth", upto(1, 1), Bool, http::http_auth),
    fetch!("http_auth_group", upto(1, 1), Str, http::http_auth_group, each http::http_auth_group_each),
    fetch!("http_auth_type", NONE, Str, http::http_auth_type),
    fetch!("http_auth_user", NONE, Str, http::http_auth_user),
    fetch!("http_auth_pass", NONE, Str, http::http_auth_pass),
];
