//! The connections of a check (HAProxy: the rules after a `connect` in tcpcheck.c). A check is a
//! list of connections run in order, each with its own connect and probe. The check's own keys are
//! the first connection, so a check without `then` is a list of one and runs the same way.

use uniproxy_acl::cond::AclSet;
use uniproxy_config::model::{HealthCheck, LinkConnect};

use super::compile::protocols_of;
use super::connect::{Progress, connection};
use super::kept::Kept;
use super::per_server::needs_h2;
use super::{CheckParams, Outcome, Sexpr, Vars, with_comment};
use crate::lb::Server;

/// The connections after the first, compiled. Each is a check of its own: the link's connect
/// values, and the probe of the link with the check's kind (`kind` is the check's for every link).
pub(super) fn compile_links(h: &HealthCheck, acls: &AclSet) -> Result<Vec<CheckParams>, String> {
    h.then
        .iter()
        .map(|link| {
            let probe = HealthCheck { kind: h.kind.clone(), fcgi: h.fcgi.clone(), ..link.probe.clone() };
            let mut p = CheckParams::compile(&probe, acls)?;
            // `default` is the check's own connection: none of its values is set here.
            let c = if link.connect.default { LinkConnect { comment: link.connect.comment.clone(), ..LinkConnect::default() } } else { link.connect.clone() };
            p.port = c.port;
            p.addr = c.addr;
            p.tls = c.tls;
            p.sni = c.sni.clone();
            p.send_proxy = c.send_proxy;
            p.socks4 = c.socks4;
            p.comment = c.comment;
            p.alpn = protocols_of(c.alpn.as_deref());
            p.port_expr = c.port_expr.as_deref().map(|e| Sexpr::compile(e, acls)).transpose()?;
            if let Some(list) = c.alpn.filter(|_| needs_h2(&p.probe) && !p.alpn.iter().any(|name| name == b"h2")) {
                return Err(format!("alpn {list} на соединении проверки HTTP/2"));
            }
            Ok(p)
        })
        .collect()
}

/// The connection `link` is, of the check `base` (its first connection, with the server's own
/// values): what the link sets, else what the check has.
pub(super) fn resolve(base: &CheckParams, link: CheckParams) -> CheckParams {
    CheckParams {
        every: base.every,
        timeout: base.timeout,
        rise: base.rise,
        fall: base.fall,
        fastinter: base.fastinter,
        downinter: base.downinter,
        init_state: base.init_state,
        log_checks: base.log_checks,
        probe: link.probe,
        agent: None,
        sni: link.sni.or_else(|| base.sni.clone()),
        // A connection with a port of its own does not take the expression of the first, nor the reverse.
        port_expr: link.port_expr.clone().or_else(|| base.port_expr.clone().filter(|_| link.port.is_none())),
        port: link.port.or(base.port),
        addr: link.addr.or(base.addr),
        tls: link.tls.or(base.tls),
        send_proxy: link.send_proxy.or(base.send_proxy),
        socks4: link.socks4.or(base.socks4),
        own_tls: None,
        observe: base.observe,
        error_limit: base.error_limit,
        on_error: base.on_error,
        links: Vec::new(),
        comment: link.comment,
        alpn: link.alpn,
        reuse: false,
        backend: None,
    }
}

/// Runs the connections of a check in order: the check's own, then each of `links`, each closed
/// before the next one opens. The first that fails ends the check, with its reason and its
/// comment. A drain of any connection drains the server when the rest pass.
pub(super) async fn connections<'a>(
    server: &Server,
    p: &'a CheckParams,
    state: (bool, u32),
    progress: &Progress<'a>,
    vars: &mut Vars,
    kept: &mut Option<Box<Kept>>,
) -> Result<Outcome, String> {
    let mut verdict = Outcome::Pass;
    for conn in std::iter::once(p).chain(p.links.iter()) {
        progress.link.set(conn.comment.as_deref());
        match connection(server, conn, state, progress, vars, kept).await {
            Ok(Outcome::Pass) => {}
            Ok(Outcome::Drain) => verdict = Outcome::Drain,
            Err(why) => return Err(with_comment(why, conn.comment.as_deref())),
        }
    }
    Ok(verdict)
}
