//! What keeps a TCP connection on the server it is meant for. `use_server` names one by its
//! backend (the first rule whose condition holds), `stick` names one by the client's entry;
//! `option persist` and `force_persist` take that server even when it is down, and
//! `option redispatch` lets a retry leave it. The same rules as HTTP's `use_server`, read on the
//! connection instead of the request. `balance hash` and `balance rdp-cookie` make the key that
//! the balancer hashes.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use uniproxy_acl::cond::{AclSet, Condition, Expr};
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx;
use uniproxy_acl::sample::Sample;
use uniproxy_config::model::{Balance, HashConfig};
use uniproxy_rules::LogFmt;
use uniproxy_rules::logfmt::RuleInfo;

use crate::stick::rules::Named as Hit;
use crate::hashing::{HashFunc, gen_hash, rdp_cookie_key};
use crate::lb::{Lease, Meant, PickError, Picker, Server, Stay, hash_func, redispatch_due};

/// What a `balance hash` or `balance rdp-cookie` hashes: a sample of the connection, or the RDP
/// cookie in its first bytes.
enum KeySource {
    Sample(Expr),
    RdpCookie(Vec<u8>),
}

/// The hash key of a connection: its source, and the hash function (`hash-type`).
pub struct ConnKey {
    source: KeySource,
    func: HashFunc,
    avalanche: bool,
}

impl ConnKey {
    /// The hash of the connection's key; `None` when the sample or the cookie is absent, and the
    /// balancer then takes its turn, as HAProxy does.
    fn of(&self, ctx: &dyn Ctx, scratch: &mut Scratch) -> Option<u64> {
        let bytes: Vec<u8> = match &self.source {
            KeySource::Sample(expr) => match expr.eval(ctx, scratch)? {
                Sample::Str(b) | Sample::Bin(b) => b.into_owned(),
                // HAProxy's c_int2bin: eight bytes, network order; a boolean is an integer first.
                Sample::Int(i) => i.to_be_bytes().to_vec(),
                Sample::Bool(b) => i64::from(b).to_be_bytes().to_vec(),
                Sample::Ip(IpAddr::V4(a)) => a.octets().to_vec(),
                Sample::Ip(IpAddr::V6(a)) => a.octets().to_vec(),
            },
            KeySource::RdpCookie(name) => rdp_cookie_key(ctx.req_payload()?, name)?.to_vec(),
        };
        Some(u64::from(gen_hash(self.func, self.avalanche, &bytes)))
    }
}

/// The server of a `use_server` line.
pub enum Used {
    One(Arc<Server>),
    /// The one that a format names (`%[req.ssl_sni]`), among those that have a name.
    Named(Box<LogFmt>, Arc<[(String, Arc<Server>)]>),
}

impl Used {
    /// `servers`: those with a name, for a line that has a format instead of one of them.
    pub fn of(text: &str, servers: &Arc<[(String, Arc<Server>)]>, acls: &AclSet) -> Result<Used, String> {
        if text.contains('%') {
            let format = LogFmt::compile(text, acls, false).map_err(|e| format!("use_server: {text}: {e}"))?;
            return Ok(Used::Named(Box::new(format), servers.clone()));
        }
        let server = servers.iter().find(|(name, _)| name == text);
        server.map(|(_, s)| Used::One(s.clone())).ok_or_else(|| format!("use_server: нет бэкенда \"{text}\""))
    }

    /// `None`: the format names nobody, and the next line is asked.
    pub fn server(&self, ctx: &dyn Ctx, scratch: &mut Scratch) -> Option<&Arc<Server>> {
        match self {
            Used::One(server) => Some(server),
            Used::Named(format, servers) => {
                let mut name = Vec::new();
                format.render_raw(ctx, &RuleInfo(ctx), scratch, &mut name);
                servers.iter().find(|(n, _)| n.as_bytes() == name).map(|(_, s)| s)
            }
        }
    }
}

/// The pins of one listener, compiled: `use_server` with the server each names, the
/// `force_persist` conditions, `persist rdp-cookie`, and the hash key.
#[derive(Default)]
pub struct TcpPins {
    /// In config order. `None` as the condition: unconditional.
    pub use_server: Vec<(Used, Option<Condition>)>,
    pub force_persist: Vec<Condition>,
    /// `option persist`.
    pub persist: bool,
    /// `option redispatch`, as in HTTP: on which retry the connection may leave its server.
    pub redispatch: Option<i32>,
    /// The key of `balance hash` and `balance rdp-cookie`.
    key: Option<ConnKey>,
    /// `persist rdp-cookie`: the name of the cookie, and the servers it may name.
    rdp: Option<(Vec<u8>, Vec<Arc<Server>>)>,
}

impl std::fmt::Debug for TcpPins {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpPins").field("use_server", &self.use_server.len()).field("persist", &self.persist).finish_non_exhaustive()
    }
}

/// The servers a connection is meant for, as its pins and its stick entry say.
#[derive(Default, Clone)]
pub struct Persist {
    /// The number of the `use_server` server that holds.
    server: Option<u64>,
    /// The stick id of the entry's server, if the entry has one.
    stick: Option<Hit>,
    /// Whether the server may be taken while it is down.
    forced: bool,
    redispatch: Option<i32>,
    /// The hash of the connection's key, if the balance hashes.
    key: Option<u64>,
    /// The server the RDP cookie of the connection names, if it names one that may be taken.
    rdp: Option<u64>,
}

impl TcpPins {
    /// The persistence of one connection. `stick`: the server the entry of the client names.
    pub fn of(&self, ctx: &dyn Ctx, scratch: &mut Scratch, stick: Option<Hit>) -> Persist {
        let by_rule = self.force_persist.iter().any(|c| c.eval(ctx, scratch));
        let forced = self.persist || by_rule;
        let server = self.use_server.iter().find_map(|(used, cond)| {
            if !cond.as_ref().is_none_or(|c| c.eval(ctx, scratch)) {
                return None;
            }
            used.server(ctx, scratch).filter(|s| forced || s.takes_its_own()).map(|s| s.number())
        });
        let key = self.key.as_ref().and_then(|k| k.of(ctx, scratch));
        let rdp = self.rdp.as_ref().and_then(|(name, servers)| rdp_server(ctx, name, servers, forced));
        Persist { server, stick, forced, redispatch: self.redispatch, key, rdp }
    }
}

impl Persist {
    /// The persistence of a connection that has no pins: only its stick entry, if it has one.
    pub fn of_stick(stick: Option<Hit>) -> Persist {
        Persist { stick, ..Persist::default() }
    }

    /// The hash of the connection's key: what `balance hash` hashes. `None` picks by the balancer.
    pub fn key(&self) -> Option<u64> {
        self.key
    }

    /// A lease on the server this attempt is meant for, if there is one with room: the `use_server`
    /// one, then the stick one. `attempt` counts from 0; on a retry that `option redispatch` makes
    /// due, the stick server is not tried. A server that is full is queued for, as long as `stay` says.
    /// Whose time is up there goes nowhere else (`Err`), as in HAProxy: the client is meant for that server.
    /// `None`: the balancer is to choose.
    pub async fn lease(&self, picker: &Picker, attempt: u32, retries: u32, avoid: &[u64], stay: Stay) -> Result<Option<Lease>, PickError> {
        let redispatch = attempt > 0 && self.redispatch.is_some_and(|n| redispatch_due(n, attempt, retries));
        // HAProxy's order: use_server, then the stick table, then the RDP cookie, which only looks
        // when nothing is assigned yet. A redispatch clears the last two (back_handle_st_cer).
        let mut wanted = [None, None, None];
        wanted[0] = self.server.map(Meant::Number);
        if !redispatch {
            wanted[1] = self.stick.map(Meant::Stick);
            wanted[2] = self.rdp.map(Meant::Number);
        }
        for meant in wanted.into_iter().flatten() {
            let Some(seat) = picker.find(meant, avoid, self.forced) else { continue };
            if let Some(lease) = picker.wait_for(&seat, self.forced, stay).await? {
                return Ok(Some(lease));
            }
        }
        Ok(None)
    }
}

/// The server that an RDP cookie names. HAProxy's `tcp_persist_rdp_cookie`: the cookie is
/// `<ip>.<port>.` where the address is the decimal of the IPv4 address read little-endian, and the
/// port is the decimal of its bytes swapped. The server must be usable, or `forced` (option persist).
fn rdp_server(ctx: &dyn Ctx, name: &[u8], servers: &[Arc<Server>], forced: bool) -> Option<u64> {
    let value = rdp_cookie_key(ctx.req_payload()?, name)?;
    let (ip, port) = rdp_target(value)?;
    servers.iter().find(|s| {
        matches!(s.addr().inet(), Some(SocketAddr::V4(a)) if a.ip().octets() == ip.to_le_bytes() && a.port() == port)
            && (forced || s.takes_its_own())
    }).map(|s| s.number())
}

/// The address and port of an RDP cookie value `<ip>.<port>.<anything>`, as HAProxy reads them.
fn rdp_target(value: &[u8]) -> Option<(u32, u16)> {
    let mut parts = value.split(|&b| b == b'.');
    let number = |p: Option<&[u8]>| -> Option<u32> {
        let p = p?;
        if p.is_empty() || !p.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(p).ok()?.parse().ok()
    };
    let ip = number(parts.next())?;
    let port = number(parts.next())?;
    // The third part must be there, as HAProxy requires the dot after the port.
    parts.next()?;
    // HAProxy casts the port to 16 bits; a cookie must not name a server by that overflow.
    let port = u16::try_from(port).ok()?;
    Some((ip, port.swap_bytes()))
}

/// What the pins are made of, as the configuration says them.
pub struct PinInput<'a> {
    /// `persist rdp-cookie`: the cookie's name; and the listener's servers.
    pub persist_rdp: Option<&'a str>,
    pub servers: &'a [Arc<Server>],
    /// The name or the format, and the condition.
    pub use_server: Vec<(&'a str, Option<&'a str>)>,
    /// The servers that have a name.
    pub named: Arc<[(String, Arc<Server>)]>,
    pub force_persist: &'a [String],
    pub persist: bool,
    pub redispatch: Option<i32>,
    pub balance: &'a Balance,
    pub hash: &'a HashConfig,
}

/// The pins as the configuration says them, with the conditions compiled: `None` if they are
/// wrong, with the errors in `errors`.
pub fn compile(input: PinInput<'_>, acls: &AclSet, errors: &mut Vec<String>) -> Option<TcpPins> {
    let mut ok = true;
    let mut cond = |text: &str| match acls.condition(text) {
        Ok(c) => Some(c),
        Err(e) => {
            errors.push(format!("условие \"{text}\": {}", e.message));
            ok = false;
            None
        }
    };
    let mut wrong = Vec::new();
    let mut pins = TcpPins { persist: input.persist, redispatch: input.redispatch, ..TcpPins::default() };
    for (name, text) in input.use_server {
        let c = match text {
            Some(t) => match cond(t) {
                Some(c) => Some(c),
                None => continue,
            },
            None => None,
        };
        match Used::of(name, &input.named, acls) {
            Ok(used) => pins.use_server.push((used, c)),
            Err(e) => wrong.push(e),
        }
    }

    for t in input.force_persist {
        if let Some(c) = cond(t) {
            pins.force_persist.push(c);
        }
    }
    ok &= wrong.is_empty();
    errors.append(&mut wrong);
    if let Some(name) = input.persist_rdp {
        pins.rdp = Some((name.as_bytes().to_vec(), input.servers.to_vec()));
    }
    let func = hash_func(input.hash.function);
    let avalanche = input.hash.avalanche;
    match input.balance {
        Balance::Hash(text) => match acls.expr(text) {
            Ok(expr) => pins.key = Some(ConnKey { source: KeySource::Sample(expr), func, avalanche }),
            Err(e) => {
                errors.push(format!("balance hash {text}: {}", e.message));
                ok = false;
            }
        },
        Balance::RdpCookie(name) => pins.key = Some(ConnKey { source: KeySource::RdpCookie(name.as_bytes().to_vec()), func, avalanche }),
        _ => {}
    }
    ok.then_some(pins)
}
