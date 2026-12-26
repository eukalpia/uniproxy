//! The built-in log formats of configuration.txt 8.2.2 to 8.2.5, byte for byte, and their
//! rendered lines against fixed log values.

use crate::common;

use common::log::Info;
use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::{FrontConn, TestCtx, TlsSession};
use uniproxy_rules::LogFmt;
use uniproxy_rules::logfmt::{self, LogInfo};

/// A request over TLS with SNI `1wt.eu`, as in the 8.2.4 example.
fn tls_ctx() -> TestCtx {
    let mut ctx = TestCtx::get("/index.html");
    ctx.sni = Some(b"1wt.eu".to_vec());
    ctx.ssl = true;
    ctx.tls_session = Some(TlsSession { protocol: "TLSv1.3", cipher: Some("TLS_AES_256_GCM_SHA384"), key_bits: None, resumed: false, curve: None, faults: Default::default() });
    ctx.front = Some(FrontConn { http_major: 1, received_proxy: false, streams_limit: None });
    ctx
}

fn render(text: &str, info: &dyn LogInfo, ctx: &TestCtx) -> String {
    let fmt = LogFmt::compile_log(text, &AclSet::new()).unwrap_or_else(|e| panic!("{text}: {e}"));
    let mut out = Vec::new();
    fmt.render_log(ctx, info, &mut Scratch::default(), &mut out);
    String::from_utf8(out).expect("utf8")
}

#[test]
fn constants_are_the_documented_strings() {
    // configuration.txt 8.2.3: "option httplog", its CLF variant is in 8.2.3 as well.
    assert_eq!(
        logfmt::builtin::HTTPLOG,
        "%ci:%cp [%tr] %ft %b/%s %TR/%Tw/%Tc/%Tr/%Ta %ST %B %CC %CS %tsc %ac/%fc/%bc/%sc/%rc %sq/%bq %hr %hs %{+Q}r"
    );
    assert_eq!(
        logfmt::builtin::HTTPLOG_CLF,
        "%{+Q}o %{-Q}ci - - [%trg] %r %ST %B \"\" \"\" %cp %ms %ft %b %s %TR %Tw %Tc %Tr %Ta %tsc %ac %fc %bc %sc %rc %sq %bq %CC %CS %hrl %hsl"
    );
    // configuration.txt 8.2.2.
    assert_eq!(
        logfmt::builtin::TCPLOG,
        "%ci:%cp [%t] %ft %b/%s %Tw/%Tc/%Tt %B %ts %ac/%fc/%bc/%sc/%rc %sq/%bq"
    );
    assert_eq!(
        logfmt::builtin::TCPLOG_CLF,
        "%{Q}o %{-Q}ci - - [%T] \"TCP \" 000 %B \"\" \"\" %cp %ms %ft %b %s %Th %Tw %Tc %Tt %U %ts-- %ac %fc %bc %sc %rc %sq %bq \"\" \"\" "
    );
    // configuration.txt 8.2.4.
    assert_eq!(
        logfmt::builtin::HTTPSLOG,
        "%ci:%cp [%tr] %ft %b/%s %TR/%Tw/%Tc/%Tr/%Ta %ST %B %CC %CS %tsc %ac/%fc/%bc/%sc/%rc %sq/%bq %hr %hs %{+Q}r %[fc_err]/%[ssl_fc_err,hex]/%[ssl_c_err]/%[ssl_c_ca_err]/%[ssl_fc_is_resumed] %[ssl_fc_sni]/%sslv/%sslc"
    );
    // configuration.txt 8.2.5: the only log-format string the section gives.
    assert_eq!(
        logfmt::builtin::ERROR_LOG_FORMAT_EXAMPLE,
        "%ci:%cp [%tr] %ft %ac/%fc %[fc_err]/%[ssl_fc_err,hex]/%[ssl_c_err]/%[ssl_c_ca_err]/%[ssl_fc_is_resumed] %[ssl_fc_sni]/%sslv/%sslc"
    );
}

#[test]
fn every_builtin_compiles_with_the_parser() {
    for text in [
        logfmt::builtin::HTTPLOG,
        logfmt::builtin::HTTPLOG_CLF,
        logfmt::builtin::TCPLOG,
        logfmt::builtin::TCPLOG_CLF,
        logfmt::builtin::HTTPSLOG,
        logfmt::builtin::ERROR_LOG_FORMAT_EXAMPLE,
    ] {
        logfmt::LogFmt::compile_log(text, &AclSet::new()).unwrap_or_else(|e| panic!("{text}: {e}"));
    }
}

#[test]
fn option_httplog_matches_the_example_of_8_2_3() {
    let ctx = TestCtx::get("/index.html");
    assert_eq!(
        render(logfmt::builtin::HTTPLOG, &Info::http_example(), &ctx),
        r#"10.0.1.2:33317 [06/Feb/2009:12:14:14.655] http-in static/srv1 10/0/30/69/109 200 2750 - - ---- 1/1/1/1/0 0/0 {1wt.eu} {} "GET /index.html HTTP/1.1""#
    );
}

#[test]
fn option_httplog_clf_renders_the_same_connection_in_clf_order() {
    let ctx = TestCtx::get("/index.html");
    assert_eq!(
        render(logfmt::builtin::HTTPLOG_CLF, &Info::http_example(), &ctx),
        "10.0.1.2 - - [06/Feb/2009:12:14:14 +0000] \"GET /index.html HTTP/1.1\" 200 2750 \"\" \"\" 33317 655 \"http-in\" \"static\" \"srv1\" 10 0 30 69 109 ---- 1 1 1 1 0 0 0 \"\" \"\" \"1wt.eu\" \"\""
    );
}

#[test]
fn option_tcplog_matches_the_example_of_8_2_2() {
    let ctx = TestCtx::get("/");
    assert_eq!(
        render(logfmt::builtin::TCPLOG, &Info::tcp_example(), &ctx),
        "10.0.1.2:33313 [06/Feb/2009:12:12:51.443] fnt bck/srv1 0/0/5007 212 -- 0/0/0/0/3 0/0"
    );
}

#[test]
fn option_tcplog_clf_keeps_its_literal_trailing_space() {
    let ctx = TestCtx::get("/");
    assert_eq!(
        render(logfmt::builtin::TCPLOG_CLF, &Info::tcp_example(), &ctx),
        "10.0.1.2 - - [06/Feb/2009:12:12:51 +0000] \"TCP \" 000 212 \"\" \"\" 33313 443 fnt bck srv1 0 0 0 5007 0 ---- 0 0 0 0 3 0 0 \"\" \"\" "
    );
}

#[test]
fn option_httpslog_on_a_tls_frontend() {
    let ctx = tls_ctx();
    // The 8.2.4 example prints "https-in" without the "~" of %ft and "0/0/0/0/0" for the
    // SSL fields; the code of log.c prints the "~" and the 16-digit hex of ssl_fc_err.
    assert_eq!(
        render(logfmt::builtin::HTTPSLOG, &Info::https_example(), &ctx),
        r#"10.0.1.2:33317 [06/Feb/2009:12:14:14.655] https-in~ static/srv1 10/0/30/69/109 200 2750 - - ---- 1/1/1/1/0 0/0 {1wt.eu} {} "GET /index.html HTTP/1.1" 0/0000000000000000/0/0/0 1wt.eu/TLSv1.3/TLS_AES_256_GCM_SHA384"#
    );
}

#[test]
fn error_log_example_on_a_tls_frontend() {
    let ctx = tls_ctx();
    assert_eq!(
        render(
            logfmt::builtin::ERROR_LOG_FORMAT_EXAMPLE,
            &Info::https_example(),
            &ctx
        ),
        "10.0.1.2:33317 [06/Feb/2009:12:14:14.655] https-in~ 1/1 0/0000000000000000/0/0/0 1wt.eu/TLSv1.3/TLS_AES_256_GCM_SHA384"
    );
}

#[test]
fn a_line_of_the_log_cannot_ask_for_what_is_gone() {
    let compile = |text: &str| logfmt::LogFmt::compile_log(text, &AclSet::new()).map(|_| ()).map_err(|e| e.message);
    for gone in ["req.hdr(host)", "hdr(host)", "res.hdr(server)", "req.cook(sid)", "req.body", "req.payload(0,4)", "base", "url32"] {
        let e = compile(&format!("%ci %[{gone}]")).unwrap_err();
        assert!(e.contains("captures"), "{gone}: {e}");
    }
    for kept in ["path", "url", "method", "req.ver", "status", "capture.req.hdr(0)", "capture.res.hdr(0)", "var(txn.x)", "src", "unique-id"] {
        compile(&format!("%ci %[{kept}]")).unwrap_or_else(|e| panic!("{kept}: {e}"));
    }
}
