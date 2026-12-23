//! The converters `srv_is_up`, `srv_queue` and `fe_exists` in a rule of a running proxy: the name
//! is the input sample, and the answer is what the proxy knows at the time of the request.

use crate::support;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";

#[test]
fn a_rule_asks_the_converters_about_servers_and_frontends_by_name() {
    let (b, _) = counting_backend(std::time::Duration::ZERO);
    let rule = format!(
        "%[str(a.test/{b}),srv_is_up] %[str(a.test/nobody),srv_is_up] %[str(a.test/{b}),srv_queue] \
         %[str(http),fe_exists] %[str(ftp),fe_exists]"
    );
    let sites = format!(
        "sites:\n  a.test:\n    to: [\"{b}\"]\n    health: off\n    http_response:\n      - 'set-header x-seen \"{rule}\"'\n"
    );
    let got = rt::block_on(async move {
        let p = proxy(&sites, HttpOptions::default());
        client(move || one(p, GET).unwrap().header("x-seen").expect("x-seen").to_owned()).await
    });
    // A server that is up answers 1, a queue with nobody in it 0; an unknown server gives no
    // answer at all, and an unknown frontend is not there.
    assert_eq!(got, "1  0 1 0", "{got:?}");
}

/// `set-var` and `unset-var` as converters in a rule: the variable is set from the request's header
/// and read by the response rules, and `unset-var` takes it away for the rules after it.
#[test]
fn a_converter_sets_and_unsets_a_variable_for_the_rules_after_it() {
    let (b, _) = counting_backend(std::time::Duration::ZERO);
    let sites = format!(
        "sites:\n  a.test:\n    to: [\"{b}\"]\n    health: off\n    http_request:\n      - 'set-header x-echo %[req.hdr(x-user),set-var(txn.who,ifnotempty)]'\n    \
         http_response:\n      - 'set-header x-who %[var(txn.who)]'\n      - 'set-header x-gone %[str(z),unset-var(txn.who)]'\n      - 'set-header x-after %[var(txn.who)]'\n"
    );
    let asked = b"GET / HTTP/1.1\r\nHost: a.test\r\nX-User: ann\r\n\r\n";
    let anonymous = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";
    let (with_user, without) = rt::block_on(async move {
        let p = proxy(&sites, HttpOptions::default());
        client(move || {
            let r = one(p, asked).unwrap();
            let a = one(p, anonymous).unwrap();
            ((r.header("x-who"), r.header("x-after")), a.header("x-who"))
        })
        .await
    });
    // The response sees the variable that the request set. The unset between two response rules
    // takes it away: the rule after it renders nothing.
    assert_eq!(with_user, (Some("ann".to_owned()), Some(String::new())));
    // `ifnotempty` keeps an empty header from setting the variable.
    assert_eq!(without, Some(String::new()));
}

/// `capture-req` stores the request's value in a declared slot, cut to the slot's length, and the
/// rules after it read it back with `capture.req.hdr`. A slot that is not declared is refused.
#[test]
fn a_converter_stores_a_value_in_a_declared_capture_slot() {
    let (b, _) = counting_backend(std::time::Duration::ZERO);
    let sites = format!(
        "sites:\n  a.test:\n    to: [\"{b}\"]\n    health: off\n    captures:\n      request:\n        - len: 4\n    \
         http_request:\n      - 'set-header x-kept %[req.hdr(x-user),capture-req(0)]'\n    \
         http_response:\n      - 'set-header x-got %[capture.req.hdr(0)]'\n"
    );
    let asked = b"GET / HTTP/1.1\r\nHost: a.test\r\nX-User: abcdefgh\r\n\r\n";
    let got = rt::block_on(async move {
        let p = proxy(&sites, HttpOptions::default());
        client(move || one(p, asked).unwrap().header("x-got").expect("x-got")).await
    });
    // The slot keeps four bytes, as HAProxy's smp_conv_req_capture cuts to the declared length.
    assert_eq!(got, "abcd");
}

#[test]
fn a_converter_names_only_declared_slots() {
    let sites = "sites:\n  a.test:\n    to: [\"127.0.0.1:1\"]\n    health: off\n    captures:\n      request:\n        - len: 4\n    \
                 http_request:\n      - 'set-header x-kept %[req.hdr(x-user),capture-req(3)]'\n";
    let config = uniproxy_config::from_yaml(sites, "t.yaml").unwrap();
    let address = |a: &uniproxy_config::model::Address| match a {
        uniproxy_config::model::Address::Ip(ip) => Ok(*ip),
        other => Err(format!("{other:?}")),
    };
    let e = match uniproxy_http::HttpService::build(&config, HttpOptions::default(), address) {
        Ok(_) => panic!("a slot that is not declared is accepted"),
        Err(e) => e,
    };
    assert!(e.contains("capture-req(3) is not a declared capture slot"), "{e}");
}

/// `when(error)` and `when(normal)` in a log format: the exchange is judged as the log level judges
/// it, so a 503 is an error and a 200 is normal. A field with no sample is `-` in the line. A rule
/// has no answer yet, so the converter gives nothing there.
#[test]
fn when_judges_the_exchange_in_the_log() {
    let format = "%[str(normal),when(normal)]|%[str(err),when(error)]|%[str(sent),when(forwarded)]";
    let ok = counting_backend(std::time::Duration::ZERO).0;
    let line = log_lines(format, &format!("    to: [\"{ok}\"]\n    health: off\n"), 1, |p| {
        assert_eq!(one(p, GET).unwrap().status, 200);
    });
    assert_eq!(line[0], "normal|-|sent", "{line:?}");
    let failing = answering(b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\r\n");
    let line = log_lines(format, &format!("    to: [\"{failing}\"]\n    health: off\n"), 1, |p| {
        assert_eq!(one(p, GET).unwrap().status, 503);
    });
    assert_eq!(line[0], "-|err|sent", "{line:?}");
}

#[test]
fn when_in_a_rule_gives_nothing_until_the_answer_is_known() {
    let (b, _) = counting_backend(std::time::Duration::ZERO);
    let sites = format!(
        "sites:\n  a.test:\n    to: [\"{b}\"]\n    health: off\n    http_response:\n      - 'set-header x-err %[str(err),when(error)]'\n      - 'set-header x-stopping %[str(no),when(stopping)]'\n"
    );
    let (err, stopping) = rt::block_on(async move {
        let p = proxy(&sites, HttpOptions::default());
        client(move || {
            let r = one(p, GET).unwrap();
            (r.header("x-err"), r.header("x-stopping"))
        })
        .await
    });
    assert_eq!((err, stopping), (Some(String::new()), Some(String::new())), "no sample: the header is empty");
}

/// `debug` writes the sample to the log before the access line, with its control bytes escaped, and
/// the rule goes on with the sample.
#[test]
fn debug_writes_the_sample_to_the_log_escaped() {
    let ok = counting_backend(std::time::Duration::ZERO).0;
    let rest = format!("    to: [\"{ok}\"]\n    health: off\n    http_request:\n      - 'set-header x-echo %[req.hdr(x-user),debug(seen)]'\n");
    let lines = log_lines("%[txn.status]", &rest, 2, |p| {
        let asked = b"GET / HTTP/1.1\r\nHost: a.test\r\nX-User: a\tb\r\n\r\n";
        assert_eq!(one(p, asked).unwrap().status, 200);
    });
    assert_eq!(lines, vec!["seen: a#09b".to_owned(), "200".to_owned()]);
}

/// `debug` with the access log turned off would write nowhere: it is refused when the configuration
/// is loaded.
#[test]
fn debug_needs_an_access_log_to_write_to() {
    let sites = "log:\n  access: off\nsites:\n  a.test:\n    to: [\"127.0.0.1:1\"]\n    http_request:\n      - 'set-header x-echo %[req.hdr(x-user),debug(seen)]'\n";
    let config = uniproxy_config::from_yaml(sites, "t.yaml").unwrap();
    let address = |a: &uniproxy_config::model::Address| match a {
        uniproxy_config::model::Address::Ip(ip) => Ok(*ip),
        other => Err(format!("{other:?}")),
    };
    let e = match uniproxy_http::HttpService::build(&config, HttpOptions::default(), address) {
        Ok(_) => panic!("debug is accepted with the access log off"),
        Err(e) => e,
    };
    assert!(e.contains("debug writes to the log"), "{e}");
}
