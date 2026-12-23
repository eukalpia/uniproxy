//! FastCGI in the configuration: `fastcgi_apps`, and `fastcgi` on a site or a route.

use uniproxy_config::from_yaml;
use uniproxy_config::model::{Action, CheckKind, Config, FastcgiSource, Proxy};

fn errors(src: &str) -> Vec<String> {
    match from_yaml(src, "config.yaml") {
        Ok(_) => Vec::new(),
        Err(list) => list.iter().map(|e| e.to_string()).collect(),
    }
}

fn valid(src: &str) -> Config {
    from_yaml(src, "config.yaml").unwrap_or_else(|e| panic!("{e:#?}\n{src}"))
}

fn proxy(config: &Config, route: usize) -> &Proxy {
    let Action::Proxy(p) = &config.sites[0].routes[route].action else { panic!("not a proxy route") };
    p
}

/// This message is among the errors.
fn error_mentions(src: &str, what: &str) {
    let errs = errors(src);
    assert!(errs.iter().any(|e| e.contains(what)), "no error with {what:?}; got {errs:#?}\n{src}");
}

#[test]
fn a_php_site_in_short_form() {
    let config = valid(
        "sites:\n  example.com:\n    to: 127.0.0.1:9000\n    fastcgi:\n      docroot: /var/www/app\n      index: index.php\n      path_info: '^(/.+\\.php)(/.*)?$'\n",
    );
    let p = proxy(&config, 0);
    let FastcgiSource::Inline(app) = &p.fastcgi.as_ref().unwrap().source else { panic!("an application in place") };
    assert_eq!((app.docroot.as_str(), app.index.as_deref()), ("/var/www/app", Some("index.php")));
    assert_eq!(app.path_info.as_deref(), Some(r"^(/.+\.php)(/.*)?$"));
    assert!(app.keep_conn && !app.log_stderr);
    assert_ne!(p.health.kind, CheckKind::Http, "an application does not speak HTTP");
}

#[test]
fn a_named_application() {
    let config = valid(
        "fastcgi_apps:\n  php:\n    docroot: /var/www/app\n    log_stderr: true\n    keep_conn: false\n    pass_header:\n      - Authorization\n      - name: X-Debug\n        if: debug\n    set_param:\n      - name: REDIRECT_STATUS\n        value: \"200\"\n        unless: \"{ src 10.0.0.0/8 }\"\n    acls:\n      debug: hdr(x-debug) -m found\nsites:\n  example.com:\n    routes:\n      - path: /admin\n        to: 127.0.0.1:9000\n        fastcgi: php\n      - to: 127.0.0.1:8080\n",
    );
    assert_eq!(proxy(&config, 0).fastcgi.as_ref().unwrap().source, FastcgiSource::Named("php".into()));
    assert!(proxy(&config, 1).fastcgi.is_none());
    let app = &config.fastcgi_apps[0].app;
    assert!(app.log_stderr && !app.keep_conn);
    assert_eq!(app.pass_header[1].cond.as_deref(), Some("if debug"));
    assert_eq!(app.set_param[0].cond.as_deref(), Some("unless { src 10.0.0.0/8 }"));
}

#[test]
fn servers_that_speak_something_else_or_are_checked_over_http_are_refused() {
    let site = |more: &str| format!("sites:\n  a.com:\n    fastcgi: {{ docroot: /srv }}\n{more}");
    error_mentions(&site("    to:\n      - addr: a:1\n        http2: true\n"), "HTTP/2");
    error_mentions(&format!("checks:\n  ping: {{ path: /ping }}\n{}", site("    to:\n      - addr: a:1\n        check: ping\n")), "не подходит");
    valid(&site("    to: a:1\n    health: { type: tcp }\n"));
}

/// The HTTP check of a route runs its application: the check takes the document root and index.
#[test]
fn an_http_check_of_a_fastcgi_route_runs_its_application() {
    let c = valid("sites:\n  a.com:\n    fastcgi: { docroot: /srv, index: index.php }\n    to: a:1\n    health: { path: /ping }\n");
    let fcgi = proxy(&c, 0).health.fcgi.clone().expect("the application of the check");
    assert_eq!((fcgi.docroot.as_str(), fcgi.index.as_str()), ("/srv", "index.php"));
}

#[test]
fn an_http_check_with_a_body_is_refused_on_fastcgi() {
    error_mentions("sites:\n  a.com:\n    fastcgi: { docroot: /srv }\n    to: a:1\n    health: { path: /ping, body: hi }\n", "тело");
}

#[test]
fn docroot_is_required_and_absolute() {
    error_mentions("fastcgi_apps:\n  php:\n    index: index.php\nsites:\n  a.com:\n    to: a:1\n", "docroot");
    error_mentions("sites:\n  a.com:\n    to: a:1\n    fastcgi:\n      docroot: site\n", "абсолютным");
}

#[test]
fn a_name_that_is_not_declared_is_an_error() {
    error_mentions("sites:\n  a.com:\n    to: a:1\n    fastcgi: nope\n", "не объявлено в fastcgi_apps");
}

#[test]
fn the_proxy_header_is_never_passed() {
    error_mentions(
        "sites:\n  a.com:\n    to: a:1\n    fastcgi:\n      docroot: /srv\n      pass_header: [Proxy]\n",
        "httpoxy",
    );
}

#[test]
fn one_condition_only() {
    error_mentions(
        "sites:\n  a.com:\n    to: a:1\n    fastcgi:\n      docroot: /srv\n      acls:\n        a: path /a\n      pass_header:\n        - name: X\n          if: a\n          unless: a\n",
        "только одно",
    );
}

#[test]
fn path_info_is_a_regex_with_one_or_two_groups() {
    error_mentions(
        "sites:\n  a.com:\n    to: a:1\n    fastcgi:\n      docroot: /srv\n      path_info: '(a(b)'\n",
        "регулярное",
    );
    error_mentions(
        "sites:\n  a.com:\n    to: a:1\n    fastcgi:\n      docroot: /srv\n      path_info: '^((a)(b)(c))$'\n",
        "одну или две группы",
    );
    valid("sites:\n  a.com:\n    to: a:1\n    fastcgi:\n      docroot: /srv\n      path_info: '^(/x)$'\n");
}

#[test]
fn an_unknown_key_of_the_application_is_an_error_with_the_allowed_ones() {
    error_mentions(
        "sites:\n  a.com:\n    to: a:1\n    fastcgi:\n      docroot: /srv\n      docrot: /x\n",
        "docroot",
    );
}

#[test]
fn fastcgi_does_not_mix_with_redirect_or_with_routes_at_the_site_level() {
    error_mentions(
        "sites:\n  a.com:\n    routes:\n      - path: /x\n        redirect: https://b.example/\n        fastcgi: php\nfastcgi_apps:\n  php:\n    docroot: /srv\n",
        "нельзя использовать вместе с redirect",
    );
    error_mentions(
        "sites:\n  a.com:\n    fastcgi: { docroot: /srv }\n    routes:\n      - to: a:1\n",
        "задаётся в маршруте",
    );
}
