//! `ring` sections: the buffers of the log, their size, timeouts and servers, `log ring@NAME`, and
//! what does not carry over (`backing-file`, other server parameters).
use crate::common;
use common::*;
use std::time::Duration;
use uniproxy_config::model::*;
use uniproxy_import::Severity;

const FRONT: &str = "frontend web\n    bind :8080\n    mode http\n    default_backend app\nbackend app\n    mode http\n    server s1 10.0.0.1:8080\n";

fn with_ring(ring: &str, global: &str) -> String {
    format!("{ring}global\n{global}{FRONT}")
}

#[test]
fn a_ring_section_becomes_a_ring_with_its_keys() {
    let src = with_ring(
        "ring events\n    description \"My local buffer\"\n    format rfc5424\n    maxlen 1200\n    size 32k\n    timeout connect 5s\n    timeout server 10000\n    server syslog1 127.0.0.1:6514 log-proto octet-count\n",
        "    log ring@events local0\n",
    );
    let (cfg, _) = ok(&src);
    let r = &cfg.rings[0];
    assert_eq!(r.name, "events");
    assert_eq!(r.description, "My local buffer");
    assert_eq!(r.format.map(|f| f.name()), Some("rfc5424"));
    assert_eq!(r.maxlen, Some(1200));
    assert_eq!(r.size, 32 << 10);
    assert_eq!((r.connect, r.server), (Duration::from_secs(5), Duration::from_secs(10)));
    assert_eq!(r.servers[0].proto, LogProto::OctetCount);
    assert_eq!(r.servers[0].server.to_string(), "127.0.0.1:6514");
}

#[test]
fn a_ring_without_keys_keeps_haproxy_defaults() {
    let (cfg, _) = ok(&with_ring("ring plain\n", "    log ring@plain local0\n"));
    let r = &cfg.rings[0];
    assert_eq!(r.description, "plain");
    assert_eq!(r.size, 16384);
    assert_eq!(r.format, None);
    assert_eq!(r.maxlen, None);
}

#[test]
fn a_ring_target_of_the_global_section_is_kept_and_takes_the_access_output() {
    let (cfg, _) = ok(&with_ring("ring events\n", "    log ring@events local0 info\n"));
    assert_eq!(cfg.log.access, AccessLog::Off, "как и при любой цели журнала, stdout выключен");
    assert_eq!(cfg.log.targets[0].text, "ring@events local0 info");
}

#[test]
fn a_ring_target_of_a_frontend_is_kept() {
    let src = "ring events\nglobal\nfrontend web\n    bind :8080\n    mode http\n    log ring@events local0\n    default_backend app\nbackend app\n    mode http\n    server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert_eq!(cfg.sites[0].log.as_ref().unwrap().targets[0].text, "ring@events local0");
}

#[test]
fn a_ring_target_that_names_no_ring_is_an_error_on_its_line() {
    let d = fail(&with_ring("ring events\n", "    log ring@nope local0\n"));
    assert!(has_error(&d, 3, "ring \"nope\" не объявлена"), "{d:#?}");
}

#[test]
fn backing_file_is_an_error_that_says_why() {
    let d = fail(&with_ring("ring events\n    backing-file /var/log/ring.bin\n", "    log ring@events local0\n"));
    assert!(has_error(&d, 2, "backing-file не переносится"), "{d:#?}");
    assert!(has_error(&d, 2, "unsafe"), "{d:#?}");
}

#[test]
fn a_server_parameter_other_than_log_proto_is_an_error() {
    let d = fail(&with_ring("ring events\n    server s1 127.0.0.1:514 weight 10\n", "    log ring@events local0\n"));
    assert!(has_error(&d, 2, "параметр server \"weight\""), "{d:#?}");
}

#[test]
fn a_server_without_a_port_is_an_error() {
    let d = fail(&with_ring("ring events\n    server s1 127.0.0.1\n", "    log ring@events local0\n"));
    assert!(has_error(&d, 2, "без порта"), "{d:#?}");
}

#[test]
fn an_unknown_format_is_an_error() {
    let d = fail(&with_ring("ring events\n    format json\n", "    log ring@events local0\n"));
    assert!(has_error(&d, 2, "неизвестный формат \"json\""), "{d:#?}");
}

#[test]
fn a_maxlen_below_the_line_bound_is_raised_with_a_warning() {
    let (cfg, d) = ok(&with_ring("ring events\n    maxlen 10\n", "    log ring@events local0\n"));
    assert_eq!(cfg.rings[0].maxlen, Some(80));
    assert!(has(&d, Severity::Warning, 2, "maxlen 10"), "{d:#?}");
}

#[test]
fn a_size_with_a_unit_and_a_zero_size() {
    let (cfg, _) = ok(&with_ring("ring events\n    size 1m\n", "    log ring@events local0\n"));
    assert_eq!(cfg.rings[0].size, 1 << 20);
    let (cfg, d) = ok(&with_ring("ring events\n    size 100\n", "    log ring@events local0\n"));
    assert_eq!(cfg.rings[0].size, 1024);
    assert!(has(&d, Severity::Warning, 2, "size 100 вне пределов"), "{d:#?}");
    let d = fail(&with_ring("ring events\n    size 0\n", "    log ring@events local0\n"));
    assert!(has_error(&d, 2, "size: неверный размер"), "{d:#?}");
}

#[test]
fn a_directive_that_a_ring_does_not_have_is_an_error() {
    let d = fail(&with_ring("ring events\n    nameserver dns1 127.0.0.1:53\n", "    log ring@events local0\n"));
    assert!(has_error(&d, 2, "не допускается в секции ring"), "{d:#?}");
}

#[test]
fn max_reuse_of_a_server_of_a_ring_is_carried_over() {
    let of = |params: &str| {
        let (cfg, _) = ok(&with_ring(&format!("ring events\n    server s1 127.0.0.1:6514 {params}\n"), ""));
        cfg.rings[0].servers[0].max_reuse
    };
    assert_eq!((of("max-reuse 9"), of("max-reuse -1"), of("")), (Some(9), None, None));
    let d = fail(&with_ring("ring events\n    server s1 127.0.0.1:6514 max-reuse many\n", ""));
    assert!(has_error(&d, 2, "max-reuse"), "{d:#?}");
}
