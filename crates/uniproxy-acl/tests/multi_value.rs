//! Review fix: multi-valued fetches match ANY value in ACLs (HAProxy 7.3.6), while as a
//! sample they still return one value (the last one).

use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::TestCtx;

fn holds(ctx: &TestCtx, cond: &str) -> bool {
    let set = AclSet::new();
    set.condition(cond).unwrap_or_else(|e| panic!("{cond}: {e}")).eval(ctx, &mut Scratch::default())
}

#[test]
fn hdr_in_acl_matches_any_comma_part_not_only_the_last() {
    let c = TestCtx::get("/").header("X-Forwarded-For", "10.1.1.1, 1.2.3.4");
    assert!(holds(&c, "{ hdr(x-forwarded-for) -m ip 10.0.0.0/8 }"), "first part must be tried");
    assert!(holds(&c, "{ hdr(x-forwarded-for) -m ip 1.2.3.4 }"));
    assert!(!holds(&c, "{ hdr(x-forwarded-for) -m ip 192.168.0.0/16 }"));
}

#[test]
fn hdr_in_acl_sees_values_across_repeated_header_lines() {
    let c = TestCtx::get("/").header("X-Tag", "a").header("X-Tag", "b, c");
    for v in ["a", "b", "c"] {
        assert!(holds(&c, &format!("{{ hdr(x-tag) {v} }}")), "{v}");
    }
    assert!(holds(&c, "{ req.fhdr(x-tag) -m str \"b, c\" }"), "fhdr keeps the whole line");
    assert!(!holds(&c, "{ req.fhdr(x-tag) b }"));
}

#[test]
fn explicit_occurrence_still_selects_one_value() {
    let c = TestCtx::get("/").header("X-Tag", "a, b");
    assert!(holds(&c, "{ hdr(x-tag,1) a }"));
    assert!(!holds(&c, "{ hdr(x-tag,1) b }"));
}

#[test]
fn every_cookie_with_the_name_is_tried() {
    let c = TestCtx::get("/").header("Cookie", "sid=old; x=1").header("Cookie", "sid=new");
    assert!(holds(&c, "{ req.cook(sid) old }"));
    assert!(holds(&c, "{ req.cook(sid) new }"));
}

#[test]
fn converters_apply_to_each_value() {
    let c = TestCtx::get("/").header("X-Tag", "ABC, Def");
    assert!(holds(&c, "{ hdr(x-tag),lower abc }"));
    assert!(holds(&c, "{ hdr(x-tag),lower def }"));
}

#[test]
fn as_a_sample_hdr_is_still_the_last_value() {
    let c = TestCtx::get("/").header("X-Tag", "a, b");
    let e = AclSet::new().expr("hdr(x-tag)").unwrap();
    let s = e.eval(&c, &mut Scratch::default()).unwrap();
    assert_eq!(s.as_bytes(), Some(&b"b"[..]));
}

#[test]
fn legacy_aliases_iterate_every_occurrence_too() {
    let c = TestCtx::get("/").header("X-Tag", "a").header("X-Tag", "b");
    assert!(holds(&c, "{ fhdr(x-tag) a }"), "fhdr = req.fhdr, all lines");
    assert!(holds(&c, "{ fhdr(x-tag) b }"));
}

#[test]
fn every_number_of_a_header_is_tried() {
    let mut c = TestCtx::get("/").header("X-Risk", "100, 0").header("X-Risk", "none, 7");
    c.res_headers.push((b"X-Risk".to_vec(), b"100, 0".to_vec()));
    for fetch in ["hdr_val", "req.hdr_val", "res.hdr_val", "shdr_val"] {
        assert!(holds(&c, &format!("{{ {fetch}(x-risk) gt 50 }}")), "{fetch}: the first");
        assert!(holds(&c, &format!("{{ {fetch}(x-risk) eq 0 }}")), "{fetch}: the next");
        assert!(!holds(&c, &format!("{{ {fetch}(x-risk) gt 100 }}")), "{fetch}: none");
        assert!(!holds(&c, &format!("!{{ {fetch}(x-risk) gt 50 }}")), "{fetch}: `!` holds when no value matches");
        assert!(holds(&c, &format!("{{ {fetch}(x-risk,2) eq 0 }}")) && !holds(&c, &format!("{{ {fetch}(x-risk,2) gt 50 }}")), "{fetch}: only the one named");
    }
    assert!(holds(&c, "{ req.hdr_val(x-risk) eq 7 }"), "what is no number is passed over");
}

#[test]
fn every_cookie_is_tried_as_a_number_and_in_a_response() {
    let mut c = TestCtx::get("/").header("Cookie", "role=1; other=5").header("Cookie", "role=0");
    for line in ["role=1; Path=/", "other=5", "role=0"] {
        c.res_headers.push((b"Set-Cookie".to_vec(), line.as_bytes().to_vec()));
    }
    for fetch in ["cook_val", "req.cook_val", "res.cook_val", "scook_val", "res.cook", "scook", "set-cookie"] {
        for value in [1, 0] {
            assert!(holds(&c, &format!("{{ {fetch}(role) {value} }}")), "{fetch} {value}");
        }
        assert!(!holds(&c, &format!("{{ {fetch}(role) 5 }}")), "{fetch}: another cookie");
        assert!(holds(&c, &format!("{{ {fetch} 5 }}")), "{fetch}: without a name every cookie");
    }
    let last = AclSet::new().expr("res.cook(role)").unwrap();
    assert_eq!(last.eval(&c, &mut Scratch::default()).unwrap().as_bytes(), Some(&b"0"[..]), "a sample is the last one");
}

#[test]
fn every_parameter_with_the_name_is_tried() {
    let mut c = TestCtx::get("/p?role=1&x=9&role=0");
    c.body = Some(b"role=1&x=9&role=0".to_vec());
    for fetch in ["url_param", "urlp", "urlp_val", "req.body_param"] {
        assert!(holds(&c, &format!("{{ {fetch}(role) 1 }}")), "{fetch}: the first");
        assert!(holds(&c, &format!("{{ {fetch}(role) 0 }}")), "{fetch}: the last");
        assert!(!holds(&c, &format!("{{ {fetch}(role) 9 }}")), "{fetch}: another parameter");
        assert!(holds(&c, &format!("{{ {fetch} 9 }}")), "{fetch}: without a name every parameter");
    }
    assert!(holds(&c, "{ urlp(ROLE,&,i) 0 }") && !holds(&c, "{ urlp(ROLE) 0 }"));
    let first = AclSet::new().expr("urlp(role)").unwrap();
    assert_eq!(first.eval(&c, &mut Scratch::default()).unwrap().as_bytes(), Some(&b"1"[..]), "a sample is the first one");
}

#[test]
fn http_auth_parses() {
    let set = AclSet::new();
    let c = set.condition("{ http_auth(staff) }");
    assert!(c.is_ok(), "{:?}", c.err());
}
