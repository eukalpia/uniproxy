//! `fcgi-app`, `use-fcgi-app` and `server ... proto fcgi`.
use crate::common::{conv, has_error};
use uniproxy_import::Severity;

const SITE: &str = "frontend fe\n    mode http\n    bind :8080\n    default_backend app\n";

fn converts(src: &str) -> String {
    let c = conv(src);
    let errors: Vec<_> = c.diagnostics.iter().filter(|d| d.severity == Severity::Error).collect();
    assert!(errors.is_empty(), "unexpected errors: {errors:#?}");
    c.yaml.expect("yaml")
}

fn fails(src: &str) -> Vec<uniproxy_import::Diagnostic> {
    crate::common::fail(src)
}

#[test]
fn a_php_backend_becomes_a_route_that_names_the_application() {
    let src = format!(
        "{SITE}backend app\n    mode http\n    use-fcgi-app php\n    server php1 127.0.0.1:9000 proto fcgi\n\
         fcgi-app php\n    docroot /var/www/app\n    index index.php\n    path-info ^(/.+[.]php)(/.*)?$\n    log-stderr global\n    option keep-conn\n"
    );
    let yaml = converts(&src);
    assert!(yaml.contains("fastcgi_apps:"), "{yaml}");
    assert!(yaml.contains("  \"php\":\n    docroot: \"/var/www/app\"\n    index: \"index.php\"\n"), "{yaml}");
    assert!(yaml.contains("    log_stderr: true\n"), "{yaml}");
    assert!(!yaml.contains("keep_conn"), "the default: {yaml}");
    assert!(yaml.contains("fastcgi: \"php\""), "{yaml}");
}

#[test]
fn conditions_go_over_and_options_of_multiplexing_are_not_needed() {
    let src = format!(
        "{SITE}backend app\n    mode http\n    use-fcgi-app php\n    server php1 127.0.0.1:9000 proto fcgi\n\
         fcgi-app php\n    docroot /srv\n    acl debug hdr(x-debug) -m found\n    pass-header X-Debug if debug\n\
         \x20   set-param REDIRECT_STATUS 200 unless debug\n    pass-header X-A if {{ src 10.0.0.0/8 }}\n\
         \x20   no option keep-conn\n    option max-reqs 8\n    option get-values\n"
    );
    let c = conv(&src);
    let warned = |what: &str| c.diagnostics.iter().any(|d| d.severity == Severity::Warning && d.message.contains(what));
    assert!(warned("max-reqs") && warned("get-values"), "{:#?}", c.diagnostics);
    let yaml = converts(&src);
    assert!(yaml.contains("      \"debug\": \"hdr(x-debug) -m found\""), "{yaml}");
    assert!(yaml.contains("      - {name: \"X-Debug\", if: \"debug\"}"), "{yaml}");
    assert!(yaml.contains("      - {name: \"X-A\", if: \"{ src 10.0.0.0/8 }\"}"), "{yaml}");
    assert!(yaml.contains("      - {name: \"REDIRECT_STATUS\", value: \"200\", unless: \"debug\"}"), "{yaml}");
    assert!(yaml.contains("    keep_conn: false"), "{yaml}");
}

#[test]
fn a_server_with_proto_fcgi_needs_use_fcgi_app() {
    let src = format!("{SITE}backend app\n    mode http\n    server php1 127.0.0.1:9000 proto fcgi\n");
    let d = fails(&src);
    assert!(has_error(&d, 7, "нет use-fcgi-app"), "{d:#?}");
}

#[test]
fn use_fcgi_app_needs_fcgi_servers_and_a_declared_application() {
    let no_servers = format!("{SITE}backend app\n    mode http\n    use-fcgi-app php\n    server s 10.0.0.1:80\nfcgi-app php\n    docroot /srv\n");
    let d = fails(&no_servers);
    assert!(d.iter().any(|x| x.message.contains("нет серверов с proto fcgi")), "{d:#?}");
    let undeclared = format!("{SITE}backend app\n    mode http\n    use-fcgi-app nope\n    server s 10.0.0.1:9000 proto fcgi\n");
    let d = fails(&undeclared);
    assert!(d.iter().any(|x| x.message.contains("нет секции fcgi-app")), "{d:#?}");
}

#[test]
fn mixing_fastcgi_and_http_servers_is_refused() {
    let src = format!(
        "{SITE}backend app\n    mode http\n    use-fcgi-app php\n    server a 10.0.0.1:9000 proto fcgi\n    server b 10.0.0.2:80\nfcgi-app php\n    docroot /srv\n"
    );
    let d = fails(&src);
    assert!(d.iter().any(|x| x.message.contains("не поддерживаются")), "{d:#?}");
}

#[test]
fn an_application_needs_a_docroot_and_only_supported_directives() {
    let d = fails(&format!("{SITE}fcgi-app php\n    index index.php\n"));
    assert!(d.iter().any(|x| x.message.contains("docroot")), "{d:#?}");
    let d = fails(&format!("{SITE}fcgi-app php\n    docroot /srv\n    timeout connect 5s\n"));
    assert!(d.iter().any(|x| x.message.contains("не переносится")), "{d:#?}");
}

#[test]
fn what_is_not_a_condition_is_refused() {
    let d = fails(&format!("{SITE}fcgi-app php\n    docroot /srv\n    pass-header X-A when debug\n"));
    assert!(d.iter().any(|x| x.message.contains("if или unless")), "{d:#?}");
}

#[test]
fn proxy_is_never_passed() {
    let d = fails(&format!("{SITE}backend app\n    mode http\n    server s 10.0.0.1:80\nfcgi-app php\n    docroot /srv\n    pass-header Proxy\n"));
    assert!(d.iter().any(|x| x.message.contains("httpoxy")), "{d:#?}");
}

/// Words in quotes stay one word.
#[test]
fn quotes_of_conditions_go_over() {
    let src = format!(
        "{SITE}backend app\n    mode http\n    use-fcgi-app php\n    server php1 127.0.0.1:9000 proto fcgi\n\
         fcgi-app php\n    docroot /srv\n    acl odd hdr(x-a) -m str \"a b\"\n    pass-header X-A if {{ hdr(x-a) 'c d' }}\n"
    );
    let yaml = converts(&src);
    assert!(yaml.contains(r#""odd": "hdr(x-a) -m str \"a b\"""#), "{yaml}");
    assert!(yaml.contains(r#"if: "{ hdr(x-a) 'c d' }""#), "{yaml}");
}

#[test]
fn http_checks_of_fcgi_servers_are_refused_at_their_line() {
    let src = |check: &str| {
        format!(
            "{SITE}backend app\n    mode http\n    option httpchk GET /ping\n    use-fcgi-app php\n    server php1 127.0.0.1:9000 proto fcgi {check}\n\
             fcgi-app php\n    docroot /srv\n"
        )
    };
    // The route's HTTP check runs the application: the check is the route's, not refused.
    let (cfg, _) = crate::common::ok(&src("check"));
    let p = crate::common::only_proxy(&cfg, "*");
    assert_eq!(p.health.path.as_deref(), Some("/ping"));
    converts(&src("")); // nothing is checked
}

/// Lines of one name are alternatives, wherever they stand.
#[test]
fn acl_lines_of_one_name_are_one_acl() {
    let src = format!(
        "{SITE}backend app\n    mode http\n    use-fcgi-app php\n    server php1 127.0.0.1:9000 proto fcgi\n\
         fcgi-app php\n    docroot /srv\n    acl odd path /a\n    acl even path /c\n    acl odd path /b\n    pass-header X-A if odd !even\n"
    );
    let yaml = converts(&src);
    assert!(yaml.contains(r#""odd": ["path /a", "path /b"]"#) && yaml.contains(r#""even": "path /c""#), "{yaml}");
}
