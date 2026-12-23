//! `log-forward` sections: what is listened to, where it goes, and the options that carry over.
use crate::common;
use common::*;
use std::time::Duration;
use uniproxy_config::model::{Address, HostPolicy};
use uniproxy_import::Severity;

const FRONT: &str = "frontend web\n    bind :8080\n    mode http\n    default_backend app\nbackend app\n    mode http\n    server s1 10.0.0.1:8080\n";

fn with_forward(forward: &str) -> String {
    format!("{forward}global\n{FRONT}")
}

#[test]
fn a_forward_section_becomes_a_forwarder_with_its_options() {
    let src = with_forward(
        "log-forward sylog\n    bind 127.0.0.1:1514\n    dgram-bind 127.0.0.1:1514\n    log udp@127.0.0.1:10001 local0\n    maxconn 20\n    timeout client 5s\n    option assume-rfc6587-ntf\n    option dont-parse-log\n",
    );
    let (cfg, _) = ok(&src);
    let f = &cfg.log_forwards[0];
    assert_eq!(f.name, "sylog");
    assert_eq!(f.bind[0].to_string(), "127.0.0.1:1514");
    assert_eq!(f.dgram_bind[0].to_string(), "127.0.0.1:1514");
    assert_eq!(f.targets[0].text, "udp@127.0.0.1:10001 local0");
    assert_eq!((f.maxconn, f.timeout_client), (20, Duration::from_secs(5)));
    assert!(f.assume_ntf && f.dont_parse && !f.global);
}

#[test]
fn log_global_adds_the_global_targets() {
    let (cfg, _) = ok(&with_forward("log-forward f\n    dgram-bind 127.0.0.1:1514\n    log global\n"));
    assert!(cfg.log_forwards[0].global);
    assert!(cfg.log_forwards[0].targets.is_empty());
}

#[test]
fn a_forward_ring_target_must_be_a_declared_ring() {
    let d = fail(&with_forward("log-forward f\n    dgram-bind 127.0.0.1:1514\n    log ring@nope local0\n"));
    assert!(has_error(&d, 3, "ring \"nope\" не объявлена"), "{d:#?}");
}

#[test]
fn option_host_is_carried() {
    let forward = |how: &str| with_forward(&format!("log-forward f\n    dgram-bind 127.0.0.1:1514\n    log global\n    option host{how}\n"));
    for (how, policy) in [("replace", HostPolicy::Replace), ("fill", HostPolicy::Fill), ("keep", HostPolicy::Keep), ("append", HostPolicy::Append)] {
        assert_eq!(ok(&forward(&format!(" {how}"))).0.log_forwards[0].host, policy);
    }
    for wrong in ["", " mine", " keep fill"] {
        assert!(has_error(&fail(&forward(wrong)), 4, "replace, fill, keep, append"));
    }
}

#[test]
fn addresses_are_read_as_those_of_a_frontend() {
    let (cfg, _) = ok(&with_forward("log-forward f\n    bind *:1514,[::1]:1515\n    bind unix@/run/log.sock\n    dgram-bind udp4@:514,udp6@:::515,:516\n    log global\n"));
    let f = &cfg.log_forwards[0];
    let told = |list: &[Address]| list.iter().map(ToString::to_string).collect::<Vec<_>>();
    assert_eq!(told(&f.bind), [":1514", "[::1]:1515", "unix:/run/log.sock"]);
    assert_eq!(told(&f.dgram_bind), ["0.0.0.0:514", "[::]:515", ":516"]);
    let d = fail(&with_forward("log-forward f\n    dgram-bind /dev/log\n    log global\n"));
    assert!(has_error(&d, 2, "только по UDP"), "{d:#?}");
}

#[test]
fn a_file_with_nothing_but_a_forwarder_is_carried() {
    let (cfg, _) = ok("log-forward f\n    dgram-bind :514\n    log udp@127.0.0.1:10001 local0\n");
    assert!(cfg.sites.is_empty() && cfg.tcp.is_empty());
}

#[test]
fn bind_parameters_are_an_error() {
    let d = fail(&with_forward("log-forward f\n    bind 127.0.0.1:1514 ssl crt /x.pem\n    log global\n"));
    assert!(has_error(&d, 2, "параметры не переносятся"), "{d:#?}");
}

#[test]
fn a_forward_without_a_listener_or_a_target_is_an_error() {
    let d = fail(&with_forward("log-forward f\n    log global\n"));
    assert!(has_error(&d, 1, "нет ни bind, ни dgram-bind"), "{d:#?}");
    let d = fail(&with_forward("log-forward f\n    dgram-bind 127.0.0.1:1514\n"));
    assert!(has_error(&d, 1, "пересылать некуда"), "{d:#?}");
}

#[test]
fn maxconn_out_of_range_is_raised_with_a_warning_and_backlog_is_not_carried() {
    let (cfg, d) = ok(&with_forward("log-forward f\n    dgram-bind 127.0.0.1:1514\n    log global\n    maxconn 0\n    backlog 10\n"));
    assert_eq!(cfg.log_forwards[0].maxconn, 1);
    assert!(has(&d, Severity::Warning, 4, "maxconn 0"), "{d:#?}");
    assert!(has(&d, Severity::Warning, 5, "backlog не переносится"), "{d:#?}");
}

#[test]
fn a_directive_the_section_does_not_have_is_an_error() {
    let d = fail(&with_forward("log-forward f\n    dgram-bind 127.0.0.1:1514\n    log global\n    mode http\n"));
    assert!(has_error(&d, 4, "не допускается в секции log-forward"), "{d:#?}");
}
