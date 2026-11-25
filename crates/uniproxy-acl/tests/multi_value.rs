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
fn http_auth_parses() {
    let set = AclSet::new();
    let c = set.condition("{ http_auth(staff) }");
    assert!(c.is_ok(), "{:?}", c.err());
}
