//! Правила `tcp-request` фронтенда, которые переносятся как есть.

use super::{Ctx, Proxy};
use crate::sections::Directive;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpRule {
    /// Текст после `tcp-request` (или `quic-initial`), как в haproxy.cfg.
    pub text: String,
    pub inherited: bool,
    pub line: usize,
}

/// `tcp-request ...`: только во фронтендах, с переносом как есть (`tcp.tcp_request`, `listen.tcp_request`).
pub(super) fn tcp_request(p: &mut Proxy, d: &Directive, cx: &mut Ctx<'_>, inherited: bool) {
    if !p.is_frontend() {
        if !inherited {
            cx.diags.error(
                d.line,
                "tcp-request в backend не переносится: правила приёма задаются во фронтенде",
            );
        }
        return;
    }
    p.tcp_rules.push(TcpRule {
        text: d.tail(1).to_string(),
        inherited,
        line: d.line,
    });
}
