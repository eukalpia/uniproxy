//! What the endpoint answers.

use std::fmt::Write as _;

use uniproxy_api::Level;

use crate::Admin;
use crate::request::{Request, What};

/// The dashboard: one page, its script and its style, embedded in the binary.
const UI_HTML: &str = include_str!("ui/index.html");
const UI_JS: &str = include_str!("ui/app.js");
const UI_CSS: &str = include_str!("ui/app.css");
/// Extra headers for the dashboard. The script comes from this origin only, nothing is
/// framed, and no referrer leaves the page. `Cache-Control: no-store` is on every reply.
const UI_HEADERS: &str = "content-security-policy: default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\nreferrer-policy: no-referrer\r\n";

pub(crate) const TEXT: &str = "text/plain; charset=utf-8";

pub(crate) struct Reply {
    status: &'static str,
    content_type: &'static str,
    /// Header lines, each with its CRLF.
    extra: &'static str,
    body: String,
}

impl Reply {
    pub(crate) fn ok(content_type: &'static str, body: String) -> Reply {
        Reply { status: "200 OK", content_type, extra: "", body }
    }

    fn text(status: &'static str, body: &str) -> Reply {
        Reply { status, content_type: TEXT, extra: "", body: body.to_owned() }
    }

    pub(crate) fn forbidden(why: &'static str) -> Reply {
        Reply::text("403 Forbidden", why)
    }

    pub(crate) fn busy(why: &'static str) -> Reply {
        Reply::text("503 Service Unavailable", why)
    }

    fn of_ui(content_type: &'static str, body: &str) -> Reply {
        Reply { extra: UI_HEADERS, ..Reply::ok(content_type, body.to_owned()) }
    }

    pub(crate) fn into_bytes(self) -> Vec<u8> {
        let Reply { status, content_type, extra, body } = self;
        let length = body.len();
        format!(
            "HTTP/1.1 {status}\r\ncontent-type: {content_type}\r\ncontent-length: {length}\r\n\
             cache-control: no-store\r\nx-content-type-options: nosniff\r\n{extra}connection: close\r\n\r\n{body}"
        )
        .into_bytes()
    }
}

pub(crate) fn bad_request(why: &str) -> Reply {
    Reply::text("400 Bad Request", why)
}

/// Whether `what` asks for a snapshot page whose size scales with the proxy configuration.
pub(crate) fn is_snapshot_page(what: &What) -> bool {
    matches!(
        what,
        What::Get(p) if matches!(p.as_slice(), b"/metrics" | b"/stats.json" | b"/stats.csv" | b"/peers.json")
    )
}

pub(crate) fn reply(admin: &Admin, request: &Request) -> Reply {
    match &request.what {
        What::Commands(_) => Reply::text("500 Internal Server Error", "commands run in answer()\n"),
        What::Get(path) => page(admin, path),
        What::Other => Reply { extra: "allow: GET, POST\r\n", ..Reply::text("405 Method Not Allowed", "GET, or POST /api\n") },
    }
}

fn page(admin: &Admin, path: &[u8]) -> Reply {
    match path {
        b"/" => Reply { extra: "location: /ui\r\n", ..Reply::text("302 Found", "found: /ui\n") },
        b"/ui" => Reply::of_ui("text/html; charset=utf-8", UI_HTML),
        b"/ui/app.js" => Reply::of_ui("text/javascript; charset=utf-8", UI_JS),
        b"/ui/app.css" => Reply::of_ui("text/css; charset=utf-8", UI_CSS),
        b"/metrics" => {
            let mut out = String::new();
            admin.snapshot().prometheus(&mut out);
            uniproxy_api::peers::prometheus(&peers_state(admin), &mut out);
            if let Some((sent, dropped)) = admin.traces.as_ref().map(|read| read()) {
                let _ = write!(
                    out,
                    "# HELP uniproxy_trace_spans_total Spans that the collector has taken, and those that were dropped.\n\
                     # TYPE uniproxy_trace_spans_total counter\n\
                     uniproxy_trace_spans_total{{outcome=\"sent\"}} {sent}\nuniproxy_trace_spans_total{{outcome=\"dropped\"}} {dropped}\n"
                );
            }
            if let Some(read) = &admin.mirrors {
                out.push_str(
                    "# HELP uniproxy_mirror_requests_total Copies of requests for a mirror: answered, without an answer in time, and never sent.\n\
                     # TYPE uniproxy_mirror_requests_total counter\n",
                );
                for (route, ended) in read() {
                    let route = uniproxy_api::peers::prom_label(&route);
                    for (outcome, n) in ["sent", "failed", "dropped"].into_iter().zip(ended) {
                        let _ = writeln!(out, "uniproxy_mirror_requests_total{{route=\"{route}\",outcome=\"{outcome}\"}} {n}");
                    }
                }
            }
            if let Some(say) = &admin.udp {
                say(&mut out);
            }
            if let Some(read) = &admin.vrrp {
                uniproxy_api::vrrp::prometheus(&read(), &mut out);
            }
            crate::api::caches::prometheus(&mut out);
            Reply::ok("text/plain; version=0.0.4; charset=utf-8", out)
        }
        b"/stats.json" => Reply::ok("application/json", admin.snapshot().to_json()),
        b"/peers.json" => Reply::ok("application/json", uniproxy_api::peers::json(&peers_state(admin))),
        b"/stats.csv" => Reply::ok("text/csv; charset=utf-8", admin.snapshot().csv()),
        // Nothing secret: clients get it to trust the sites.
        b"/ca.pem" => match admin.internal_ca.as_ref().map(|root| root.get()) {
            Some(Some(root)) => Reply::ok("application/x-pem-file", root.clone()),
            Some(None) => Reply::text("503 Service Unavailable", "there is no root certificate yet\n"),
            None => Reply::text("404 Not Found", "no site has tls: internal\n"),
        },
        b"/healthz" => Reply::text("200 OK", "ok\n"),
        _ => Reply::text("404 Not Found", "not found\n"),
    }
}

/// The `peers` snapshot, copied out of the lock: the runtime publishes it, and nothing waits for it.
pub(crate) fn peers_state(admin: &Admin) -> uniproxy_api::peers::PeersState {
    admin.peers.as_ref().map(|p| p.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()).unwrap_or_default()
}

/// Admin with the right token, else user (read-only).
pub(crate) fn level(admin: &Admin, request: &Request) -> Level {
    match (&admin.token, &request.bearer) {
        (Some(token), Some(given)) if constant_time_eq(given, token.as_bytes()) => Level::Admin,
        _ => Level::User,
    }
}

/// Equality whose time depends only on the lengths.
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_reply_says_not_to_sniff_its_type() {
        for reply in [Reply::ok(TEXT, "x".into()), Reply::text("404 Not Found", "n"), Reply::forbidden("f")] {
            let text = String::from_utf8(reply.into_bytes()).unwrap();
            assert!(text.contains("\r\nx-content-type-options: nosniff\r\n"), "{text}");
        }
    }
}
