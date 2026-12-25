//! `hdr` in an http-response rule: a value is of the response, a condition is about the request
//! (configuration.txt 7.3.6: "contrary to the hdr() sample fetch method, the hdr_* ACL keywords
//! unambiguously apply to the request headers"; `acl_kws` in http_acl.c has `hdr` among them).

use crate::common::*;
use uniproxy_rules::Phase;

#[test]
fn hdr_in_a_value_is_of_the_response() {
    let rs = parse(Phase::Response, &["set-header y %[hdr(x)]", "set-header z %[req.hdr(x)]"]).expect("parses");
    let mut ctx = request().header("x", "asked");
    ctx.res_headers.push((b"x".to_vec(), b"answered".to_vec()));
    let (_, edits) = run(&rs, &ctx);
    let of = |name: &[u8]| edits.response_headers().unwrap().iter().find(|(n, _)| n == name).map(|(_, v)| v.clone());
    assert_eq!((of(b"y"), of(b"z")), (Some(b"answered".to_vec()), Some(b"asked".to_vec())));
}

#[test]
fn hdr_in_a_condition_is_of_the_request() {
    for (rule, status) in [
        ("deny if { hdr(x) asked }", Some(502)),
        ("deny if { hdr_beg(x) ask }", Some(502)),
        ("deny if { hdr(x) answered }", None),
        ("deny if { res.hdr(x) answered }", Some(502)),
    ] {
        let rs = parse(Phase::Response, &[rule]).expect("parses");
        let mut ctx = request().header("x", "asked");
        ctx.res_headers.push((b"x".to_vec(), b"answered".to_vec()));
        let (v, _) = run(&rs, &ctx);
        let got = matches!(v, uniproxy_rules::Verdict::Respond(_)).then(|| respond_status(&v));
        assert_eq!(got, status, "{rule}");
    }
}
