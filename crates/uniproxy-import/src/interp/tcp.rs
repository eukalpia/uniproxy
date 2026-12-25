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
/// `tcp-response`: the rules on what the server says first. Only a listener (frontend) has them here.
pub(super) fn tcp_response(p: &mut Proxy, d: &Directive, _cx: &mut Ctx<'_>, inherited: bool) {
    // A backend keeps its `tcp-response content` rules: a `mode http` one becomes an `http-response`
    // rule of its route, and `routes/tcp_content.rs` says what a `mode tcp` one does.
    p.tcp_response.push(TcpRule { text: d.tail(1).to_string(), inherited, line: d.line });
}

pub(super) fn tcp_request(p: &mut Proxy, d: &Directive, cx: &mut Ctx<'_>, inherited: bool) {
    // A backend takes only the `content` rules (and `inspect-delay`): the rules that take a
    // connection are the frontend's.
    if !p.is_frontend() && !inherited {
        let text = d.tail(1);
        if !text.starts_with("content ") && !text.starts_with("inspect-delay") {
            cx.diags.error(d.line, "в backend принимаются только tcp-request content: connection и session задаются во фронтенде");
            return;
        }
    }
    p.tcp_rules.push(TcpRule {
        text: d.tail(1).to_string(),
        inherited,
        line: d.line,
    });
}
