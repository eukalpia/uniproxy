//! What the importer does with hostile or security-relevant input: text that goes into the YAML,
//! `setenv` growth, files named by the configuration, and directives that change the security of the
//! result. Each of them either comes through unchanged or stops the import with a message.

use crate::common::*;
use uniproxy_import::{Severity, convert};

fn one_rule(rule_line: &str) -> String {
    format!(
        "frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        {rule_line}\
        \x20   default_backend app\n\
backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n"
    )
}

fn global(line: &str) -> String {
    format!("global\n{line}\n{}", one_rule(""))
}

#[test]
fn a_header_value_with_a_control_character_is_an_error_at_its_line() {
    // A line break or NUL in a value would reach the YAML as an escape and end up in the header.
    for escape in ["\\x00", "\\x0d", "\\x0a"] {
        let d = fail(&one_rule(&format!("    http-request set-header X-T \"a{escape}b\"\n")));
        assert!(has_error(&d, 4, "управляющие"), "{escape}: {d:#?}");
    }
}

#[test]
fn a_line_separator_in_a_value_is_quoted_in_the_yaml() {
    let src = one_rule(&format!("    http-request set-header X-T 'a{}b'\n", '\u{2028}'));
    let c = conv(&src);
    let yaml = c.yaml.expect("yaml");
    assert!(!yaml.contains('\u{2028}'), "{yaml}");
    let (cfg, _) = ok(&src);
    assert_eq!(site(&cfg, "*").routes[0].headers.set[0].1, "a\u{2028}b");
}

#[test]
fn comments_with_line_breaks_cannot_end_the_comment() {
    // The file name is the first comment, a warning the second: both are escaped.
    let c = convert(&global("    ssl-server-verify none"), "a\u{2028}b\rc.cfg", None);
    let yaml = c.yaml.expect("a warning only");
    assert!(!yaml.contains('\r') && !yaml.contains('\u{2028}'), "{yaml}");
    assert!(yaml.contains("a\\u2028b\\u000Dc.cfg"), "{yaml}");
    assert!(yaml.lines().take_while(|l| l.starts_with('#')).count() >= 2, "{yaml}");
}

#[test]
fn a_byte_order_mark_is_escaped_in_comments_and_values() {
    // YAML refuses a file with this character in a comment, so the importer reported a bug of its own.
    let c = convert(&global("    ssl-server-verify none"), "a\u{FEFF}b.cfg", None);
    let yaml = c.yaml.expect("a warning only");
    assert!(yaml.contains("a\\uFEFFb.cfg") && !yaml.contains('\u{FEFF}'), "{yaml}");

    let src = one_rule("    http-request set-header X-T 'a\u{FEFF}b'\n");
    let (cfg, _) = ok(&src);
    assert_eq!(site(&cfg, "*").routes[0].headers.set[0].1, "a\u{FEFF}b");
    assert!(!conv(&src).yaml.expect("yaml").contains('\u{FEFF}'));
}

#[test]
fn setenv_cannot_grow_a_value_without_bound() {
    let mut src = String::from("global\n    setenv A x\n");
    for _ in 0..30 {
        src.push_str("    setenv A \"${A}${A}\"\n");
    }
    src.push_str("defaults\n    mode http\n");
    let d = fail(&src);
    assert!(d.iter().any(|x| x.severity == Severity::Error && x.message.contains("длиннее")), "{d:#?}");
}

#[test]
fn one_line_cannot_expand_past_the_limit() {
    let mut src = String::from("global\n    setenv A ");
    src.push_str(&"x".repeat(60 * 1024));
    src.push_str("\n    setenv B 1\ndefaults\n    mode http\n");
    let rule = format!("    http-request set-header X-Long \"{}\"\n", "${A}".repeat(40));
    let d = fail(&format!("{src}{}", one_rule(&rule)));
    assert!(d.iter().any(|x| x.message.contains("1 МиБ")), "{d:#?}");
}

#[test]
fn a_crt_list_is_not_read_without_the_directory_of_the_configuration() {
    let src = "frontend web\n\
        \x20   bind :443 ssl crt /etc/ssl/a.pem crt-list /dev/zero\n\
        \x20   mode http\n\
        \x20   default_backend app\n\
backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n";
    let c = conv(src);
    assert!(c.diagnostics.iter().any(|d| d.message.contains("каталог конфига не задан")), "{:#?}", c.diagnostics);
}

#[test]
fn a_crt_list_that_is_not_a_regular_file_is_not_read() {
    let src = "frontend web\n\
        \x20   bind :443 ssl crt /etc/ssl/a.pem crt-list /dev/zero\n\
        \x20   mode http\n\
        \x20   default_backend app\n\
backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n";
    let c = convert(src, "haproxy.cfg", Some(std::env::temp_dir().as_path()));
    assert!(c.diagnostics.iter().any(|d| d.message.contains("не проверен")), "{:#?}", c.diagnostics);
}

fn with_backend_line(line: &str) -> String {
    one_rule("").replace("\nbackend app\n", &format!("\nbackend app\n{line}"))
}

#[test]
fn http_reuse_never_is_a_warning_and_no_idle_connection_is_kept() {
    // HAProxy reads the mode from the backend, so the directive belongs there.
    let (cfg, d) = ok(&with_backend_line("        http-reuse never\n"));
    assert!(has_warning(&d, 6, "новое соединение"), "{d:#?}");
    assert_eq!(proxy(&site(&cfg, "*").routes[0]).pool_max_conn, Some(0));
    let (cfg, d) = ok(&with_backend_line("        http-reuse safe\n"));
    assert!(d.is_empty(), "{d:#?}");
    assert_eq!(proxy(&site(&cfg, "*").routes[0]).pool_max_conn, None);
}

#[test]
fn http_reuse_never_in_a_frontend_is_said_to_do_nothing() {
    let (cfg, d) = ok(&one_rule("    http-reuse never\n"));
    assert!(has_warning(&d, 4, "не действует"), "{d:#?}");
    assert_eq!(proxy(&site(&cfg, "*").routes[0]).pool_max_conn, None);
}

#[test]
fn chroot_is_run_chroot_and_a_required_verification_is_silent() {
    let (cfg, d) = ok(&global("    chroot /var/empty"));
    assert!(d.is_empty(), "{d:#?}");
    assert_eq!(cfg.run.chroot.as_deref(), Some(std::path::Path::new("/var/empty")));
    let d = warns(&global("    ssl-server-verify required"));
    assert!(!d.iter().any(|x| x.message.contains("ssl-server-verify")), "{d:#?}");
    let d = warns(&global("    ssl-server-verify none"));
    assert!(d.iter().any(|x| x.message.contains("ssl-server-verify none")), "{d:#?}");
}

#[test]
fn network_namespaces_go_with_the_listener_and_the_servers() {
    let src = |of_server: &str| format!("frontend web\n    bind :8080 namespace blue\n    mode http\n    default_backend app\nbackend app\n    mode http\n    server s1 10.0.0.1:8080 {of_server}\n");
    let (cfg, _) = ok(&src("namespace red"));
    assert_eq!(cfg.listen.http_opts.namespace.as_deref(), Some("blue"));
    let uniproxy_config::model::Action::Proxy(p) = &cfg.sites[0].routes[0].action else { panic!("no proxy") };
    assert_eq!(p.backends[0].socket_as(&p.server_socket).namespace.as_deref(), Some("red"));
    assert_eq!(ok(&src("")).0.listen.https_opts.namespace, None);
    // What would go elsewhere than it says is an error.
    assert!(has_error(&fail(&src("namespace *")), 7, "PROXY"));
}

/// Without any effect on what is served: a warning that says why, and the rest is there.
#[test]
fn what_is_said_of_the_scheduler_is_left_out() {
    let src = "frontend web\n    bind :8080 nice 5 thread 1/all\n    mode http\n    http-request set-nice 10 if { path /slow }\n    http-request set-header x-a b\n    default_backend app\nbackend app\n    mode http\n    server s1 10.0.0.1:8080\n";
    let (cfg, d) = ok(src);
    for (line, word) in [(2, "\"nice\""), (2, "--threads"), (4, "set-nice")] {
        assert!(d.iter().any(|x| x.line == line && x.message.contains(word)), "{line} {word}: {d:#?}");
    }
    assert!(!format!("{:?}", cfg.sites).contains("set-nice") && format!("{:?}", cfg.sites).contains("x-a"));
}

/// Warnings of a configuration that imports.
fn warns(src: &str) -> Vec<uniproxy_import::Diagnostic> {
    conv(src).diagnostics
}

#[test]
fn a_warning_that_names_a_line_break_keeps_it_inside_its_comment() {
    // The directive name is quoted with an escaped line break; the warning repeats it.
    let src = format!("global\n    \"wurfl-\\x0a    injected: 1\"\n{}", one_rule(""));
    let c = conv(&src);
    let yaml = c.yaml.expect("a warning only");
    assert!(!yaml.lines().any(|l| l.trim_start().starts_with("injected")), "{yaml}");
    assert!(yaml.contains("\\u000A"), "{yaml}");
}

#[test]
fn chroot_auto_and_a_relative_directory_are_said_about() {
    // HAProxy does not start without the jail of `auto`, and does without that of `opportunistic`.
    let d = fail(&global("    chroot auto"));
    assert!(has_error(&d, 2, "chroot auto"), "{d:#?}");
    let (cfg, d) = ok(&global("    chroot opportunistic"));
    assert!(has_warning(&d, 2, "chroot opportunistic"), "{d:#?}");
    assert!(cfg.run.chroot.is_none());
    let d = fail(&global("    chroot var/empty"));
    assert!(has_error(&d, 2, "абсолютный"), "{d:#?}");
    let (cfg, d) = ok(&global("    chroot /"));
    assert!(d.is_empty(), "{d:#?}");
    assert!(cfg.run.chroot.is_none());
}

#[test]
fn mworker_max_reloads_is_carried_over_and_zero_is_an_error() {
    let (cfg, d) = ok(&global("    mworker-max-reloads 3"));
    assert!(d.is_empty(), "{d:#?}");
    assert_eq!(cfg.run.mworker_max_reloads, 3);
    // HAProxy drops the old process at once with 0; here 0 means no limit, so it is not taken.
    let d = fail(&global("    mworker-max-reloads 0"));
    assert!(has_error(&d, 2, "mworker-max-reloads"), "{d:#?}");
}

#[test]
fn http_error_file_requires_base_dir_and_refuses_non_regular_files() {
    let dir = std::env::temp_dir().join(format!("uniproxy-import-errfile-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let page = dir.join("err.txt");
    std::fs::write(&page, "secret page\n").unwrap();
    let src_secret = one_rule(&format!(
        "    http-error status 503 content-type text/plain file {}\n",
        page.display()
    ));
    let c_no_base = convert(&src_secret, "haproxy.cfg", None);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(c_no_base.yaml.is_none(), "must not read file without base_dir: {:?}", c_no_base.yaml);
    assert!(
        c_no_base.diagnostics.iter().any(|d| d.severity == Severity::Error),
        "{:#?}",
        c_no_base.diagnostics
    );

    let src_dev = one_rule("    http-error status 503 content-type text/plain file /dev/zero\n");
    let c_dev = convert(&src_dev, "haproxy.cfg", Some(std::env::temp_dir().as_path()));
    assert!(c_dev.yaml.is_none());
    assert!(
        c_dev.diagnostics.iter().any(|d| d.severity == Severity::Error && d.message.contains("не обычный файл")),
        "{:#?}",
        c_dev.diagnostics
    );
}

/// What a word says is a value, or an error at its line, and never a key of the output.
#[test]
fn words_of_checks_and_tables_cannot_write_keys() {
    let with = |line: &str| format!("{}    {line}\n", global("    nbthread 1"));
    for (line, needle) in [
        (r#"option httpchk "GET, timeout: 1s, x: {" /"#, "option httpchk"),
        (r#"option httpchk "GET, every: 1s}\n        backend_tls: {verify: false}\n        #" /"#, "option httpchk"),
        ("option httpchk get /", "заглавные"),
        (r#"http-check send meth "GET, rise: 1""#, "http-check send meth"),
        (r#"stick-table type "ip\n    size: 1" size 1k store gpc0"#, "stick-table"),
        (r#"stick-table type "|" size 1k store gpc0"#, "stick-table"),
    ] {
        let d = fail(&with(line));
        assert!(d.iter().any(|x| x.line > 0 && x.message.contains(needle)), "{line}: {d:#?}");
        assert!(!d.iter().any(|x| x.message.starts_with(uniproxy_import::OWN_BUG)), "{line}: {d:#?}");
    }
}
