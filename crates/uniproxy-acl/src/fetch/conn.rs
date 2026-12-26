//! Layer 4 (7.3.3), TLS (7.3.4) and connection/internal counters (7.3.2).
//!
//! Counters are read through [`Ctx::counter`] by HAProxy's fetch name. The optional argument
//! is passed as the counter's argument: a frontend, backend or `backend/server` name. An
//! integer argument makes the fetch fail, because it cannot be a name.

use std::cell::RefCell;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use crate::ctx::{CertFaults, Ctx};
use crate::fact::Fact;
use crate::sample::{Arg, Sample};

/// HAProxy's `src_is_local` / `dst_is_local`: whether the address is one of this machine. The
/// kernel is asked as HAProxy asks it (`addr_is_local`): a UDP socket binds only to an address of
/// its own. Nothing is sent. A link-local IPv6 address comes without its interface here and is
/// taken for a remote one.
fn is_local(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    // The system lets sockets have some addresses that are those of no machine.
    let is_nobodys = ip.is_unspecified() || ip.is_multicast();
    !is_nobodys && (ip.is_loopback() || ASKED.with_borrow_mut(|asked| asked.whether(ip, Instant::now(), belongs_here)))
}

fn belongs_here(ip: IpAddr) -> bool {
    UdpSocket::bind((ip, 0)).is_ok_and(|s| s.local_addr().is_ok_and(|own| s.connect(own).is_ok()))
}

thread_local! {
    static ASKED: RefCell<Asked> = const { RefCell::new(Asked([None; KEPT])) };
}

/// Addresses that a thread remembers.
const KEPT: usize = 64;
/// How long an answer is good. A machine may get an address while it runs, or lose one (VRRP), and that is to be seen
/// at once.
const GOOD_FOR: Duration = Duration::from_millis(500);

/// What the system has said a moment ago: the rules ask for every request, and it takes several calls to find out.
struct Asked([Option<(IpAddr, bool, Instant)>; KEPT]);

impl Asked {
    /// Whether `ip` is one of this machine: as it was said before `now`, or as `ask` says.
    fn whether(&mut self, ip: IpAddr, now: Instant, ask: impl FnOnce(IpAddr) -> bool) -> bool {
        let last = match ip {
            IpAddr::V4(ip) => ip.octets()[3],
            IpAddr::V6(ip) => ip.octets().iter().fold(0, |sum, b| sum ^ b),
        };
        let place = &mut self.0[usize::from(last) % KEPT];
        match *place {
            Some((of, is, until)) if of == ip && now < until => is,
            _ => {
                let is = ask(ip);
                *place = Some((ip, is, now + GOOD_FOR));
                is
            }
        }
    }
}

pub(super) fn src<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.src().map(|a| Sample::Ip(a.ip()))
}

pub(super) fn src_port<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.src().map(|a| Sample::Int(i64::from(a.port())))
}

pub(super) fn dst<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.dst().map(|a| Sample::Ip(a.ip()))
}

pub(super) fn dst_port<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.dst().map(|a| Sample::Int(i64::from(a.port())))
}

pub(super) fn src_is_local<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.src().map(|a| Sample::Bool(is_local(a.ip())))
}

pub(super) fn dst_is_local<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.dst().map(|a| Sample::Bool(is_local(a.ip())))
}

/// `ssl_fc`: true when the front connection is TLS, locally deciphered. Always has a value.
pub(super) fn ssl_fc<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Bool(ctx.ssl_fc()))
}

/// `ssl_c_used`: the client presented a certificate (on a TLS connection).
pub(super) fn ssl_c_used<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.ssl_fc().then(|| Sample::Bool(ctx.ssl_client_cert().is_some()))
}

/// What is wrong with the certificate of the client. (One that the operator does not let pass has
/// ended the handshake.)
fn fault(ctx: &dyn Ctx, which: fn(CertFaults) -> u8) -> Option<Sample<'_>> {
    ctx.ssl_fc().then(|| Sample::Int(ctx.tls_session().map_or(0, |s| i64::from(which(s.faults)))))
}

/// `ssl_c_verify`: 0 when the certificate verified, or when there is none.
pub(super) fn ssl_c_verify<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    fault(ctx, |f| f.last)
}

/// `ssl_c_err`: the first error of the certificate itself.
pub(super) fn ssl_c_err<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    fault(ctx, |f| f.leaf)
}

/// `ssl_c_ca_err`: the first error of those above it.
pub(super) fn ssl_c_ca_err<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    fault(ctx, |f| f.ca)
}

/// `ssl_c_ca_err_depth`: how far above the client's own that one is.
pub(super) fn ssl_c_ca_err_depth<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    fault(ctx, |f| f.ca_depth)
}

/// `ssl_c_der`: the client certificate, DER.
pub(super) fn ssl_c_der<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.ssl_client_cert().map(|d| Sample::Bin(std::borrow::Cow::Borrowed(d)))
}

/// The TLS session of the frontend, present only on TLS connections.
fn front_tls(ctx: &dyn Ctx) -> Option<crate::ctx::TlsSession> {
    ctx.tls_session()
}

pub(super) fn ssl_fc_protocol<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    front_tls(ctx).map(|s| Sample::Str(std::borrow::Cow::Borrowed(s.protocol.as_bytes())))
}

pub(super) fn ssl_fc_cipher<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    front_tls(ctx)?.cipher.map(|c| Sample::Str(std::borrow::Cow::Borrowed(c.as_bytes())))
}

pub(super) fn ssl_fc_alg_keysize<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    front_tls(ctx)?.key_bits.map(|b| Sample::Int(i64::from(b)))
}

pub(super) fn ssl_fc_use_keysize<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    front_tls(ctx)?.key_bits.map(|b| Sample::Int(i64::from(b)))
}

/// `ssl_fc_is_resumed`: false, not a failed sample, without TLS.
pub(super) fn ssl_fc_is_resumed<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Bool(front_tls(ctx).is_some_and(|s| s.resumed)))
}

/// `ssl_fc_has_crt`: the client presented a certificate on this connection.
pub(super) fn ssl_fc_has_crt<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.ssl_fc().then(|| Sample::Bool(ctx.ssl_client_cert().is_some()))
}

/// `ssl_fc_has_early`: the client has sent early data, and its handshake is not over: what it says may be the
/// repetition of a recording.
pub(super) fn ssl_fc_has_early<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.ssl_fc().then(|| Sample::Bool(matches!(ctx.fact(Fact::EarlyData), Some(Sample::Bool(true)))))
}

/// The group name OpenSSL 3.2 gives (`SSL_get0_group_name`), for the groups the TLS layer uses.
fn group_name(name: &str) -> Option<&'static str> {
    Some(match name {
        "X25519" => "x25519",
        "P-256" => "secp256r1",
        "P-384" => "secp384r1",
        _ => return None,
    })
}

/// `ssl_fc_curve`: the key-exchange group of the front session.
pub(super) fn ssl_fc_curve<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    let name = group_name(ctx.tls_session()?.curve?)?;
    Some(Sample::Str(std::borrow::Cow::Borrowed(name.as_bytes())))
}

/// `ssl_bc_curve`: the key-exchange group of the backend session.
pub(super) fn ssl_bc_curve<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    let name = group_name(back_tls(ctx)?.curve?)?;
    Some(Sample::Str(std::borrow::Cow::Borrowed(name.as_bytes())))
}

/// `ssl_fc_early_rcvd`: the client has sent early data on this connection, whether or not its handshake is over now.
pub(super) fn ssl_fc_early_rcvd<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.ssl_fc().then(|| Sample::Bool(ctx.fact(Fact::EarlyData).is_some()))
}

/// `ssl_fc_err` and `ssl_bc_err`: 0. A handshake that failed ends the connection before any
/// rule runs, so a connection that reaches a rule has no error.
pub(super) fn ssl_fc_err<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.ssl_fc().then_some(Sample::Int(0))
}

pub(super) fn ssl_bc_err<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    back_tls(ctx).map(|_| Sample::Int(0))
}

/// `ssl_fc_err_str` and `ssl_bc_err_str`: HAProxy gives a string only for a non-zero error
/// code, so there is never one here (see [`ssl_fc_err`]).
pub(super) fn ssl_err_str<'c>(_ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    None
}

/// The backend connection of the response (`bc_*`, `srv_*`, `ssl_bc_*`).
fn back(ctx: &dyn Ctx) -> Option<crate::ctx::BackConn> {
    ctx.backend_conn()
}

pub(super) fn bc_dst<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    back(ctx)?.server_addr.map(|a| Sample::Ip(a.ip()))
}

pub(super) fn bc_dst_port<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    back(ctx)?.server_addr.map(|a| Sample::Int(i64::from(a.port())))
}

pub(super) fn bc_src<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    back(ctx)?.local_addr.map(|a| Sample::Ip(a.ip()))
}

pub(super) fn bc_src_port<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    back(ctx)?.local_addr.map(|a| Sample::Int(i64::from(a.port())))
}

/// `bc_http_major`: 1 or 2.
pub(super) fn bc_http_major<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    back(ctx).map(|b| Sample::Int(if b.http2_streams.is_some() { 2 } else { 1 }))
}

/// `bc_settings_streams_limit`: always 1 for HTTP/1.
pub(super) fn bc_settings_streams_limit<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    back(ctx).map(|b| Sample::Int(i64::from(b.http2_streams.unwrap_or(1))))
}

pub(super) fn bc_nb_streams<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.fact(Fact::ServerStreams)
}

/// `bc_glitches`: with HTTP/1 the first of them ends the connection.
pub(super) fn bc_glitches<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.fact(Fact::ServerGlitches)
}

pub(super) fn bc_reused<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    back(ctx).map(|b| Sample::Bool(b.reused))
}

/// `bc_err` / `bc_err_name` / `bc_err_str`: a response came back, so the connection succeeded.
pub(super) fn bc_err<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    back(ctx).map(|_| Sample::Int(0))
}

pub(super) fn bc_err_name<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    back(ctx).map(|_| Sample::Str(std::borrow::Cow::Borrowed(b"")))
}

pub(super) fn bc_err_str<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    back(ctx).map(|_| Sample::Str(std::borrow::Cow::Borrowed(b"Success")))
}

pub(super) fn srv_id<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    back(ctx).map(|b| Sample::Int(b.server_id))
}

/// `srv_is_up([<backend>/]<server>)`; without an argument, of the server that answered.
pub(super) fn srv_is_up<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    if args.is_empty() {
        return back(ctx).map(|b| Sample::Bool(b.up));
    }
    counter(ctx, "srv_is_up", args).map(|s| Sample::Bool(matches!(s, Sample::Int(1))))
}

pub(super) fn srv_iweight<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    if args.is_empty() {
        return back(ctx).map(|b| Sample::Int(i64::from(b.initial_weight)));
    }
    counter(ctx, "srv_iweight", args)
}

pub(super) fn srv_weight<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    if args.is_empty() {
        return back(ctx).map(|b| Sample::Int(i64::from(b.weight)));
    }
    counter(ctx, "srv_weight", args)
}

/// `ssl_bc`: the backend connection is TLS.
pub(super) fn ssl_bc<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    back(ctx).map(|b| Sample::Bool(b.tls.is_some()))
}

fn back_tls(ctx: &dyn Ctx) -> Option<crate::ctx::TlsSession> {
    back(ctx)?.tls
}

pub(super) fn ssl_bc_protocol<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    back_tls(ctx).map(|s| Sample::Str(std::borrow::Cow::Borrowed(s.protocol.as_bytes())))
}

pub(super) fn ssl_bc_cipher<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    back_tls(ctx)?.cipher.map(|c| Sample::Str(std::borrow::Cow::Borrowed(c.as_bytes())))
}

pub(super) fn ssl_bc_alg_keysize<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    back_tls(ctx)?.key_bits.map(|b| Sample::Int(i64::from(b)))
}

pub(super) fn ssl_bc_use_keysize<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    back_tls(ctx)?.key_bits.map(|b| Sample::Int(i64::from(b)))
}

pub(super) fn ssl_bc_is_resumed<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Bool(back_tls(ctx).is_some_and(|s| s.resumed)))
}

pub(super) fn ssl_bc_alpn<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    back_tls(ctx)?;
    ctx.backend_alpn().map(|s| Sample::Str(std::borrow::Cow::Borrowed(s)))
}

/// `ssl_bc_sni`: the SNI name sent to the backend server, on a TLS backend connection.
pub(super) fn ssl_bc_sni<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    back_tls(ctx)?;
    super::bytes_fact(ctx, crate::fact::Fact::BackendSni).map(|s| Sample::Str(std::borrow::Cow::Borrowed(s)))
}

/// `ssl_fc_crtname`: the name of the certificate the proxy showed, as the configuration names
/// it. Without a name (a certificate given in code) there is no sample.
pub(super) fn ssl_fc_crtname<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    super::bytes_fact(ctx, crate::fact::Fact::CrtName).map(|s| Sample::Str(std::borrow::Cow::Borrowed(s)))
}

pub(super) fn ssl_fc_sni<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.ssl_sni().map(|s| Sample::Str(s.into()))
}

pub(super) fn ssl_fc_alpn<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.alpn().map(|s| Sample::Str(s.into()))
}

/// `ssl_fc_has_sni`: false (not a failed sample) when the client sent no SNI.
pub(super) fn ssl_fc_has_sni<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Bool(ctx.ssl_sni().is_some()))
}

/// The frontend connection as accepted (`fc_src`, `fc_dst`, ...). Rules may change `src` and
/// `dst` with `set-src` / `set-dst`; these keep the original pair.
fn front_addr(ctx: &dyn Ctx, pick: fn((SocketAddr, SocketAddr)) -> SocketAddr) -> Option<SocketAddr> {
    ctx.front_addrs().map(pick)
}

pub(super) fn fc_src<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    front_addr(ctx, |p| p.0).map(|a| Sample::Ip(a.ip()))
}

pub(super) fn fc_src_port<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    front_addr(ctx, |p| p.0).map(|a| Sample::Int(i64::from(a.port())))
}

pub(super) fn fc_dst<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    front_addr(ctx, |p| p.1).map(|a| Sample::Ip(a.ip()))
}

pub(super) fn fc_dst_port<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    front_addr(ctx, |p| p.1).map(|a| Sample::Int(i64::from(a.port())))
}

pub(super) fn fc_src_is_local<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    front_addr(ctx, |p| p.0).map(|a| Sample::Bool(is_local(a.ip())))
}

pub(super) fn fc_dst_is_local<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    front_addr(ctx, |p| p.1).map(|a| Sample::Bool(is_local(a.ip())))
}

/// `fc_http_major`: 1 for HTTP/1.x, 2 for HTTP/2.
pub(super) fn fc_http_major<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.front_conn().map(|f| Sample::Int(i64::from(f.http_major)))
}

/// `fc_err`: 0 where there are requests; `log.error_format` is for the connections that failed.
pub(super) fn fc_err<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.fact(Fact::ClientError).or_else(|| ctx.front_conn().map(|_| Sample::Int(0)))
}

/// `fc_err_name`: empty when there is no error.
pub(super) fn fc_err_name<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.fact(Fact::ClientErrorName).or_else(|| ctx.front_conn().map(|_| Sample::Str(std::borrow::Cow::Borrowed(b""))))
}

/// `fc_err_str`: the message of error 0 in HAProxy's table (8.2.5).
pub(super) fn fc_err_str<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.fact(Fact::ClientErrorText).or_else(|| ctx.front_conn().map(|_| Sample::Str(std::borrow::Cow::Borrowed(b"Success"))))
}

/// `fc_rcvd_proxy`: whether the client sent a PROXY header.
pub(super) fn fc_rcvd_proxy<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.front_conn().map(|f| Sample::Bool(f.received_proxy))
}

/// `fc_settings_streams_limit`: absent when the client's limit is not known to the rules.
pub(super) fn fc_settings_streams_limit<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.front_conn()?.streams_limit.map(Sample::Int)
}

pub(super) fn fc_nb_streams<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.fact(Fact::ClientStreams)
}

/// `fc_glitches`: with HTTP/1 the first of them ends the connection.
pub(super) fn fc_glitches<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.fact(Fact::ClientGlitches)
}

/// Shared body of the counter fetches. No argument: the Ctx picks the current object.
/// A string argument names the object. Any other argument shape fails.
pub(super) fn counter<'c>(ctx: &'c dyn Ctx, name: &str, args: &[Arg]) -> Option<Sample<'c>> {
    let arg = match args {
        [] => None,
        [Arg::Str(s)] => Some(s.as_str()),
        _ => return None,
    };
    ctx.counter(name, arg).map(Sample::Int)
}

macro_rules! counter_fetches {
    ($($fn_name:ident => $counter:literal),* $(,)?) => {
        $(
            pub(super) fn $fn_name<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
                counter(ctx, $counter, args)
            }
        )*
    };
}

counter_fetches! {
    fe_conn => "fe_conn",
    fe_req_rate => "fe_req_rate",
    fe_sess_rate => "fe_sess_rate",
    be_conn => "be_conn",
    be_conn_free => "be_conn_free",
    be_sess_rate => "be_sess_rate",
    nbsrv => "nbsrv",
    avg_queue => "avg_queue",
    queue => "queue",
    connslots => "connslots",
    srv_conn => "srv_conn",
    srv_conn_free => "srv_conn_free",
    srv_queue => "srv_queue",
    srv_sess_rate => "srv_sess_rate",
    srv_uweight => "srv_uweight",
    act_conn => "act_conn",
    dst_conn => "dst_conn",
    thread => "thread",
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_asked_about_once_in_a_while() {
        let (mut asked, start) = (Asked([None; KEPT]), Instant::now());
        let at = |ms| start + Duration::from_millis(ms);
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        let never = |_| panic!("it is known");
        assert!(!asked.whether(ip("10.0.0.7"), at(0), |_| false));
        assert!(!asked.whether(ip("10.0.0.7"), at(400), never));
        // The machine has taken it over.
        assert!(asked.whether(ip("10.0.0.7"), at(900), |_| true));
        assert!(asked.whether(ip("10.0.0.7"), at(1300), never));
        // What is known of one is not said of another, wherever that is kept.
        for other in ["10.0.1.7", "10.0.0.71", "::7", "10.0.0.8"] {
            assert!(!asked.whether(ip(other), at(1300), |_| false), "{other}");
        }
        assert!(!asked.whether(ip("10.0.0.7"), at(1300), |_| false), "that place has another one now");
    }
}
