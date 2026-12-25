//! `tcp-check expect` with the forms that need the reply in hex or a log-format string: `rbinary`,
//! `string-lf` and `binary-lf`, with `!`. They are converted; the rest of the text is shown only in
//! the log of HAProxy, so `on-success`, `on-error` and `status-code` are warnings.

use crate::common::*;
use uniproxy_config::model::*;

fn tcp_app(backend: &str) -> String {
    format!(
        "frontend mail\n\
         \x20   bind :2525\n\
         \x20   mode tcp\n\
         \x20   default_backend mx\n\
         backend mx\n\
         \x20   mode tcp\n\
         {backend}    server m1 10.0.0.5:25 check\n"
    )
}

fn steps(src: &str) -> Vec<TcpStep> {
    let (cfg, _) = ok(src);
    cfg.tcp[0].pool.health.tcp_steps.clone()
}

#[test]
fn tcp_check_expect_rbinary_string_lf_and_binary_lf_are_converted() {
    let backend = "    option tcp-check\n\
                   \x20   tcp-check connect\n\
                   \x20   tcp-check expect rbinary ^0001\n\
                   \x20   tcp-check expect ! string-lf %[str(x)]\n\
                   \x20   tcp-check expect binary-lf %[str(0a)]\n";
    assert_eq!(
        steps(&tcp_app(backend)),
        vec![
            TcpStep::Expect(TcpExpect::RBinary("^0001".into()), None, ExpectOpts::default()),
            TcpStep::Expect(TcpExpect::Not(Box::new(TcpExpect::StringLf("%[str(x)]".into()))), None, ExpectOpts::default()),
            TcpStep::Expect(TcpExpect::BinaryLf("%[str(0a)]".into()), None, ExpectOpts::default()),
        ]
    );
}

#[test]
fn tcp_check_expect_on_success_is_a_warning_and_the_rule_stays() {
    let backend = "    option tcp-check\n\
                   \x20   tcp-check connect\n\
                   \x20   tcp-check expect string OK on-success ready\n";
    let (cfg, d) = ok(&tcp_app(backend));
    assert_eq!(cfg.tcp[0].pool.health.tcp_steps.len(), 1);
    assert!(d.iter().any(|x| x.message.contains("on-success")), "{d:#?}");
}
