//! Fetch table, `lookup`, `NOT_IMPLEMENTED` coverage and config-time argument checks.

use crate::fetch_common;

use uniproxy_acl::fetch::{self, ArgError, ArgSpec, NOT_IMPLEMENTED, check_args, lookup};
use uniproxy_acl::sample::{Arg, Kind};

use fetch_common::{def, i, s};

fn check(name: &str, args: &[Arg]) -> Result<(), ArgError> {
    check_args(def(name), args)
}

#[test]
fn lookup_is_exact_and_finds_dotted_and_plain_names() {
    assert!(lookup("hdr").is_some());
    assert!(lookup("req.hdr").is_some());
    assert!(lookup("HDR").is_none(), "names are case-sensitive");
    assert!(lookup("hdr(").is_none());
    assert!(lookup("").is_none());
}

#[test]
fn every_table_entry_is_found_under_its_own_name_once() {
    let mut names = std::collections::HashSet::new();
    for d in fetch::table() {
        assert!(names.insert(d.name), "duplicate table entry {}", d.name);
        assert_eq!(lookup(d.name).map(|x| x.name), Some(d.name));
    }
    assert!(names.len() > 90, "table has {} entries", names.len());
}

#[test]
fn argument_shapes_match_haproxy_signatures() {
    assert_eq!(def("hdr").args, ArgSpec::Some { min: 1, max: 2 });
    assert_eq!(def("req.cook").args, ArgSpec::Some { min: 0, max: 1 });
    assert_eq!(def("url_param").args, ArgSpec::Some { min: 0, max: 3 });
    assert_eq!(def("srv_conn").args, ArgSpec::Some { min: 1, max: 1 });
    assert_eq!(def("always_true").args, ArgSpec::None);
    assert_eq!(def("ssl_fc").args, ArgSpec::None);
    assert_eq!(def("hdr").out, Kind::Str);
    assert_eq!(def("hdr_val").out, Kind::Int);
    assert_eq!(def("ssl_fc").out, Kind::Bool);
    assert_eq!(def("src").out, Kind::Ip);
}

#[test]
fn not_implemented_names_are_absent_from_the_table_and_unique() {
    let mut seen = std::collections::HashSet::new();
    for (name, reason) in NOT_IMPLEMENTED {
        assert!(seen.insert(*name), "duplicate NOT_IMPLEMENTED entry {name}");
        assert!(
            lookup(name).is_none(),
            "{name} is both implemented and listed as missing"
        );
        assert!(!reason.trim().is_empty(), "{name} has no reason");
    }
    // A floor against an accidental mass deletion, not an exact count.
    assert!(
        NOT_IMPLEMENTED.len() > 50,
        "{} entries",
        NOT_IMPLEMENTED.len()
    );
}

#[test]
fn connection_and_tls_facts_are_implemented_not_listed() {
    // The frontend, backend and TLS fetches of 7.3.3 and 7.3.4 that the proxy can answer.
    for name in [
        "fc_src", "fc_src_port", "fc_dst", "fc_dst_port", "fc_src_is_local", "fc_dst_is_local",
        "fc_http_major", "fc_err", "fc_err_name", "fc_err_str", "fc_rcvd_proxy",
        "fc_settings_streams_limit", "bc_dst", "bc_dst_port", "bc_src", "bc_src_port",
        "bc_http_major", "bc_settings_streams_limit", "bc_reused", "bc_err", "bc_err_name",
        "bc_err_str", "srv_id", "srv_name", "srv_is_up", "srv_iweight", "srv_weight",
        "ssl_fc_protocol", "ssl_fc_cipher", "ssl_fc_alg_keysize", "ssl_fc_use_keysize",
        "ssl_fc_is_resumed", "ssl_fc_has_crt", "ssl_fc_has_early", "ssl_bc", "ssl_bc_protocol",
        "ssl_bc_cipher", "ssl_bc_alg_keysize", "ssl_bc_use_keysize", "ssl_bc_is_resumed",
        "ssl_bc_alpn",
    ] {
        assert!(lookup(name).is_some(), "{name} is not in the table");
        assert!(NOT_IMPLEMENTED.iter().all(|(n, _)| *n != name), "{name} is still listed as missing");
    }
}

#[test]
fn not_implemented_lists_known_gaps_with_reasons() {
    let find = |n: &str| {
        NOT_IMPLEMENTED
            .iter()
            .find(|(x, _)| *x == n)
            .map(|(_, r)| *r)
    };
    assert!(find("sc_http_req_rate").is_none(), "stick counters are implemented");
    assert!(lookup("sc0_http_req_rate").is_some());
    assert!(find("sc_tracked").is_none(), "sc_tracked is implemented");
    assert!(lookup("sc_tracked").is_some());
    assert!(find("ssl_c_r_dn").is_none(), "ssl_c_r_dn is implemented from the kept chain");
    assert!(find("ssl_bc_session_id").is_some(), "rustls keeps no session ID");
    assert!(find("ssl_c_s_dn").is_none(), "ssl_c_s_dn is implemented");
    for implemented in ["res.ver", "wait_end", "fe_name", "be_name", "txn.sess_term_state"] {
        assert!(find(implemented).is_none() && lookup(implemented).is_some(), "{implemented}");
    }
    assert!(find("acl").is_none() && lookup("acl").is_some());
}

#[test]
fn header_fetches_require_a_name_and_nonzero_occurrence() {
    assert!(matches!(
        check("hdr", &[]),
        Err(ArgError::Count {
            min: 1,
            max: 2,
            got: 0,
            ..
        })
    ));
    assert!(matches!(
        check("hdr", &[s("a"), i(1), i(2)]),
        Err(ArgError::Count { got: 3, .. })
    ));
    assert!(matches!(
        check("hdr", &[i(3)]),
        Err(ArgError::Type { index: 1, .. })
    ));
    assert!(matches!(
        check("hdr", &[s("a"), s("1")]),
        Err(ArgError::Type { index: 2, .. })
    ));
    assert!(matches!(
        check("hdr", &[s("a"), i(0)]),
        Err(ArgError::Invalid { index: 2, .. })
    ));
    assert!(matches!(
        check("hdr", &[s("")]),
        Err(ArgError::Invalid { index: 1, .. })
    ));
    assert!(check("hdr", &[s("host")]).is_ok());
    assert!(check("hdr", &[s("host"), i(-1)]).is_ok());
}

#[test]
fn zero_argument_fetches_reject_arguments() {
    assert!(matches!(
        check("always_true", &[i(1)]),
        Err(ArgError::Count {
            min: 0,
            max: 0,
            got: 1,
            ..
        })
    ));
    assert!(matches!(
        check("ssl_fc", &[s("x")]),
        Err(ArgError::Count { .. })
    ));
    assert!(matches!(
        check("src", &[s("x")]),
        Err(ArgError::Count { .. })
    ));
}

#[test]
fn constants_check_their_literal_syntax() {
    assert!(matches!(
        check("int", &[s("12")]),
        Err(ArgError::Type { index: 1, .. })
    ));
    assert!(check("int", &[i(12)]).is_ok());
    assert!(matches!(
        check("bool", &[s("maybe")]),
        Err(ArgError::Invalid { .. })
    ));
    assert!(check("bool", &[s("1")]).is_ok());
    assert!(
        matches!(check("bin", &[s("abc")]), Err(ArgError::Invalid { .. })),
        "odd length"
    );
    assert!(matches!(
        check("bin", &[s("zz")]),
        Err(ArgError::Invalid { .. })
    ));
    assert!(check("bin", &[s("4142")]).is_ok());
    assert!(matches!(
        check("ipv4", &[s("1.2.3")]),
        Err(ArgError::Invalid { .. })
    ));
    assert!(check("ipv6", &[s("::1")]).is_ok());
    assert!(matches!(
        check("meth", &[s("GE T")]),
        Err(ArgError::Invalid { .. })
    ));
}

#[test]
fn time_and_random_arguments_are_checked() {
    assert!(matches!(
        check("date", &[i(0), s("h")]),
        Err(ArgError::Invalid { index: 2, .. })
    ));
    assert!(check("date", &[i(0), s("ms")]).is_ok());
    assert!(check("date", &[]).is_ok());
    assert!(matches!(
        check("rand", &[i(0)]),
        Err(ArgError::Invalid { .. })
    ));
    assert!(matches!(
        check("rand", &[i(-5)]),
        Err(ArgError::Invalid { .. })
    ));
    assert!(check("rand", &[i(10)]).is_ok());
    assert!(matches!(
        check("uuid", &[i(5)]),
        Err(ArgError::Invalid { .. })
    ));
    assert!(check("uuid", &[i(7)]).is_ok());
}

#[test]
fn variable_names_need_a_known_scope() {
    assert!(matches!(
        check("var", &[]),
        Err(ArgError::Count { min: 1, .. })
    ));
    assert!(matches!(
        check("var", &[s("bogus.x")]),
        Err(ArgError::Invalid { index: 1, .. })
    ));
    assert!(matches!(
        check("var", &[s("txn.")]),
        Err(ArgError::Invalid { index: 1, .. })
    ));
    assert!(check("var", &[s("txn.x"), s("default")]).is_ok());
    assert!(check("var", &[s("proc.x")]).is_ok());
}

#[test]
fn url_param_delimiter_and_flag_are_checked() {
    assert!(check("url_param", &[]).is_ok());
    assert!(check("url_param", &[s("a"), s("&"), s("i")]).is_ok());
    assert!(matches!(
        check("url_param", &[s("a"), s("&&")]),
        Err(ArgError::Invalid { index: 2, .. })
    ));
    assert!(matches!(
        check("url_param", &[s("a"), s("&"), s("x")]),
        Err(ArgError::Invalid { index: 3, .. })
    ));
    assert!(matches!(
        check("url_param", &[s("a"), s("&"), s("i"), s("i")]),
        Err(ArgError::Count { .. })
    ));
}

#[test]
fn query_option_and_delimiters_are_checked() {
    assert!(check("query", &[s("with_qm")]).is_ok());
    assert!(matches!(
        check("query", &[s("x")]),
        Err(ArgError::Invalid { .. })
    ));
    assert!(check("req.hdr_names", &[s(";")]).is_ok());
    assert!(matches!(
        check("req.hdr_names", &[s("")]),
        Err(ArgError::Invalid { .. })
    ));
    assert!(matches!(
        check("req.cook_names", &[s("")]),
        Err(ArgError::Invalid { .. })
    ));
}

#[test]
fn counters_and_env_argument_shapes() {
    assert!(matches!(
        check("srv_conn", &[]),
        Err(ArgError::Count { min: 1, max: 1, .. })
    ));
    assert!(check("srv_conn", &[s("be/s")]).is_ok());
    assert!(matches!(
        check("fe_conn", &[s("a"), s("b")]),
        Err(ArgError::Count { .. })
    ));
    assert!(matches!(
        check("be_conn", &[i(1)]),
        Err(ArgError::Type { index: 1, .. })
    ));
    assert!(matches!(
        check("env", &[]),
        Err(ArgError::Count { min: 1, .. })
    ));
    assert!(check("env", &[s("PATH")]).is_ok());
}

#[test]
fn argument_errors_name_the_fetch_and_position() {
    let msg = check("hdr", &[s("a"), i(0)]).unwrap_err().to_string();
    assert!(msg.contains("hdr"), "{msg}");
    assert!(msg.contains('2'), "{msg}");
    let count = check("hdr", &[]).unwrap_err().to_string();
    assert!(count.contains('1') && count.contains('2'), "{count}");
}

#[test]
fn what_reads_the_response_is_known() {
    let of_response = |name: &str| uniproxy_acl::fetch::lookup(name).unwrap_or_else(|| panic!("{name}")).of_response();
    for name in ["status", "res.hdr", "shdr", "shdr_cnt", "res.cook", "scook", "scook_val", "set-cookie", "capture.res.hdr", "res.len"] {
        assert!(of_response(name), "{name}");
    }
    for name in ["src", "hdr", "req.cook", "cook", "path", "capture.req.hdr", "var", "sc_conn_cnt", "src_conn_cnt"] {
        assert!(!of_response(name), "{name}");
    }
}
