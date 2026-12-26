//! Site options: connection mode, forwarded, captures, unique-id, http-after-response,
//! error pages and timeout http-request.
use crate::common;
use common::*;
use std::path::PathBuf;
use uniproxy_config::model::*;
use uniproxy_import::Severity;

fn site_with(front: &str, back: &str) -> String {
    format!(
        "frontend web\n\
         \x20   bind :8080\n\
         \x20   mode http\n\
         \x20   acl h hdr(host) -i a.example.com\n\
         {front}\
         \x20   use_backend app if h\n\
         backend app\n\
         \x20   mode http\n\
         {back}\
         \x20   server s1 10.0.0.1:8080\n"
    )
}

#[test]
fn http_server_close_maps_to_connection_mode() {
    let (cfg, _) = ok(&site_with("    option http-server-close\n", ""));
    assert_eq!(site(&cfg, "a.example.com").options.connection, ConnMode::ServerClose);
}

#[test]
fn httpclose_in_frontend_and_backend_is_one_mode() {
    let (cfg, _) = ok(&site_with("    option httpclose\n", "    option httpclose\n"));
    assert_eq!(site(&cfg, "a.example.com").options.connection, ConnMode::Close);
}

#[test]
fn different_connection_modes_on_frontend_and_backend_are_error() {
    let d = fail(&site_with("    option httpclose\n", "    option http-server-close\n"));
    assert!(has_error(&d, 9, "режим соединения"), "{d:#?}");
}

#[test]
fn originalto_maps_and_its_arguments_are_refused() {
    let (cfg, _) = ok(&site_with("    option originalto\n", ""));
    assert!(site(&cfg, "a.example.com").options.originalto);
    let d = fail(&site_with("    option originalto except 10.0.0.0/8\n", ""));
    assert!(has_error(&d, 5, "originalto"), "{d:#?}");
}

#[test]
fn forwarded_without_arguments_means_proto_and_client() {
    let (cfg, _) = ok(&site_with("    option forwarded\n", ""));
    assert_eq!(site(&cfg, "a.example.com").options.forwarded, [ForwardedParam::Proto, ForwardedParam::For]);
}

#[test]
fn forwarded_with_listed_parameters_keeps_them_in_order() {
    let (cfg, _) = ok(&site_with("    option forwarded proto host\n", ""));
    assert_eq!(site(&cfg, "a.example.com").options.forwarded, [ForwardedParam::Proto, ForwardedParam::Host]);
}

#[test]
fn forwarded_expression_form_is_refused() {
    let d = fail(&site_with("    option forwarded for-expr hdr(x-for)\n", ""));
    assert!(has_error(&d, 5, "for-expr"), "{d:#?}");
}

#[test]
fn send_name_header_and_restrict_names_map() {
    let src = site_with("    http-send-name-header X-Srv\n    http-restrict-req-hdr-names reject\n", "");
    let (cfg, _) = ok(&src);
    let o = &site(&cfg, "a.example.com").options;
    assert_eq!(o.send_name_header.as_deref(), Some("X-Srv"));
    assert_eq!(o.restrict_req_hdr_names, Some(RestrictHdrNames::Reject));
}

#[test]
fn restrict_names_with_unknown_mode_is_error() {
    let d = fail(&site_with("    http-restrict-req-hdr-names allow\n", ""));
    assert!(has_error(&d, 5, "http-restrict-req-hdr-names"), "{d:#?}");
}

#[test]
fn captures_keep_order_and_direction() {
    let front = "    capture request header User-Agent len 64\n    capture response header x-cache len 16\n    capture request header x-id len 8\n";
    let (cfg, _) = ok(&site_with(front, ""));
    let c = &site(&cfg, "a.example.com").captures;
    let req: Vec<(&str, usize)> = c.request.iter().map(|s| (s.header.as_deref().unwrap_or(""), s.len)).collect();
    assert_eq!(req, [("user-agent", 64), ("x-id", 8)]);
    assert_eq!(c.response.len(), 1);
    assert_eq!(c.response[0].header.as_deref(), Some("x-cache"));
}

#[test]
fn capture_length_out_of_range_is_error() {
    let d = fail(&site_with("    capture request header x len 5000\n", ""));
    assert!(has_error(&d, 5, "len"), "{d:#?}");
}

#[test]
fn a_capture_belongs_to_the_frontend() {
    let d = fail(&site_with("", "    capture request header x len 8\n"));
    assert!(has_error(&d, 8, "backend"), "{d:#?}");
}

#[test]
fn declared_slots_are_numbered_with_the_captured_headers() {
    let front = "    declare capture request len 8\n    capture request header x-id len 9\n    http-request capture path id 0\n";
    let (cfg, _) = ok(&site_with(front, ""));
    let slots = &site(&cfg, "a.example.com").captures.request;
    let slots: Vec<_> = slots.iter().map(|s| (s.header.as_deref(), s.len)).collect();
    assert_eq!(slots, [(None, 8), (Some("x-id"), 9)]);
    let d = fail(&site_with("    declare capture request 8\n", ""));
    assert!(has_error(&d, 5, "declare"), "{d:#?}");
}

#[test]
fn unique_id_format_and_header_map() {
    let front = "    unique-id-format %[uuid]\n    unique-id-header X-Request-Id\n";
    let (cfg, _) = ok(&site_with(front, ""));
    let u = site(&cfg, "a.example.com").unique_id.clone().expect("unique_id");
    assert_eq!(u, UniqueId { format: "%[uuid]".into(), header: Some("X-Request-Id".into()) });
}

#[test]
fn unique_id_header_without_format_is_warning() {
    let (cfg, diags) = ok(&site_with("    unique-id-header X-Request-Id\n", ""));
    assert!(site(&cfg, "a.example.com").unique_id.is_none());
    assert!(diags.iter().any(|d| d.severity == Severity::Warning && d.line == 5), "{diags:#?}");
}

#[test]
fn http_after_response_in_frontend_goes_to_site() {
    let (cfg, _) = ok(&site_with("    http-after-response set-header X-After yes\n", ""));
    let s = site(&cfg, "a.example.com");
    assert_eq!(s.http_after_response.len(), 1);
    assert_eq!(s.http_after_response[0].text, "set-header X-After yes");
}

#[test]
fn http_after_response_in_backend_goes_to_the_route() {
    let (cfg, _) = ok(&site_with("", "    http-after-response set-header X-Route yes\n"));
    let p = only_proxy(&cfg, "a.example.com");
    assert_eq!(p.backends.len(), 1);
    let route = &site(&cfg, "a.example.com").routes[0];
    assert_eq!(route.http_after_response[0].text, "set-header X-Route yes");
}

#[test]
fn http_after_response_with_unknown_acl_is_error() {
    let d = fail(&site_with("    http-after-response set-header X-A yes if nope\n", ""));
    assert!(has_error(&d, 5, "nope"), "{d:#?}");
}

#[test]
fn errorfile_and_errorloc_map_to_site_errors() {
    let front = "    errorfile 503 /etc/haproxy/503.http\n    errorloc 404 /missing\n    errorloc303 500 https://status.example.com\n";
    let (cfg, _) = ok(&site_with(front, ""));
    let e = &site(&cfg, "a.example.com").errors;
    assert_eq!(e[0], ErrorEntry { code: 503, action: ErrorAction::File(PathBuf::from("/etc/haproxy/503.http")) });
    assert_eq!(e[1], ErrorEntry { code: 404, action: ErrorAction::Loc { url: "/missing".into(), code: 302 } });
    assert_eq!(e[2], ErrorEntry { code: 500, action: ErrorAction::Loc { url: "https://status.example.com".into(), code: 303 } });
}

#[test]
fn errorfile_with_unknown_status_is_error() {
    let d = fail(&site_with("    errorfile 418 /x.http\n", ""));
    assert!(has_error(&d, 5, "418"), "{d:#?}");
}

#[test]
fn errorfile_in_backend_is_error() {
    let d = fail(&site_with("", "    errorfile 503 /x.http\n"));
    assert!(has_error(&d, 8, "бэкенде"), "{d:#?}");
}

#[test]
fn the_smaller_of_two_header_timeouts_is_taken_with_a_warning() {
    let mut src = site_with("    timeout http-request 5s\n", "");
    src.push_str("frontend other\n    bind :8080\n    mode http\n    timeout http-request 3s\n    acl o hdr(host) -i b.example.com\n    use_backend app if o\n");
    let (cfg, diags) = ok(&src);
    assert_eq!(cfg.limits.header_timeout, std::time::Duration::from_secs(3));
    assert!(diags.iter().any(|d| d.line == 5 && d.message.contains("timeout http-request")), "{diags:#?}");
}

#[test]
fn http_use_proxy_header_becomes_an_option_of_the_site() {
    let of = |lines: &str| site(&ok(&site_with(lines, "")).0, "a.example.com").options.proxy_headers;
    assert!(of("    option http-use-proxy-header\n"));
    assert!(!of("    option http-use-proxy-header\n    no option http-use-proxy-header\n"));
}
