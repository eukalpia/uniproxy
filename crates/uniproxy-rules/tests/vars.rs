//! Variables: who sees them, how much they hold, and the conditions of `set-var`.

use uniproxy_acl::sample::Sample;
use uniproxy_rules::Vars;
use uniproxy_rules::vars::VarCond;

fn text(s: &str) -> Sample<'static> {
    Sample::Str(s.as_bytes().to_vec().into())
}

#[test]
fn those_of_the_process_are_shared_and_the_others_are_not() {
    let (mut a, b) = (Vars::default(), Vars::default());
    a.put("sess.vars_test", Some(text("a")));
    a.put("proc.vars_test", Some(text("all")));
    assert_eq!((a.get("sess.vars_test"), b.get("sess.vars_test")), (Some(text("a")), None));
    assert_eq!((a.get("proc.vars_test"), b.get("proc.vars_test")), (Some(text("all")), Some(text("all"))));
    a.put("proc.vars_test", None);
    a.put("sess.vars_test", None);
    assert_eq!((a.get("sess.vars_test"), b.get("proc.vars_test")), (None, None));
}

/// `set-var-fmt(proc.x) %[var(proc.x)]%[path]` would grow for ever.
#[test]
fn a_text_is_cut_to_a_buffer() {
    let mut v = Vars::default();
    for sample in [Sample::Str(vec![b'x'; 100_000].into()), Sample::Bin(vec![b'x'; 100_000].into())] {
        v.put("txn.long", Some(sample));
        let Some(Sample::Str(kept) | Sample::Bin(kept)) = v.get("txn.long") else { panic!() };
        assert_eq!(kept.len(), 16 * 1024);
    }
}

#[test]
fn the_conditions_are_those_of_the_manual() {
    let holds = |cond: &str, name: &str, existed, now: Option<Sample<'_>>, new: Sample<'_>| {
        VarCond::named(cond).unwrap().holds(name, existed, now.as_ref(), &new)
    };
    let (one, two) = (Sample::Int(1), Sample::Int(2));
    // Unset, a variable exists still; one of the process exists before anything is set.
    for (name, existed, exists) in [("txn.a", false, false), ("txn.a", true, true), ("proc.a", false, true)] {
        assert_eq!(holds("ifexists", name, existed, None, one.clone()), exists, "{name}");
        assert_eq!(holds("ifnotexists", name, existed, None, one.clone()), !exists, "{name}");
        assert!(holds("ifnotset", name, existed, None, one.clone()) && !holds("ifset", name, existed, None, one.clone()));
    }
    assert!(holds("ifset", "txn.a", false, Some(one.clone()), two.clone()));
    // What is asked is whether the variable is greater than the input.
    assert!(holds("ifgt", "txn.a", true, Some(two.clone()), one.clone()) && !holds("ifgt", "txn.a", true, Some(one.clone()), one.clone()));
    assert!(holds("iflt", "txn.a", true, Some(one.clone()), two.clone()) && !holds("iflt", "txn.a", true, Some(two.clone()), one.clone()));
    assert!(holds("ifgt", "txn.a", true, Some(text("z")), one.clone()) && holds("iflt", "txn.a", false, None, one.clone()));
    // Numbers are never empty.
    assert!(holds("ifempty", "txn.a", false, None, text("")) && !holds("ifempty", "txn.a", false, None, Sample::Int(0)));
    assert!(holds("ifnotempty", "txn.a", false, None, Sample::Int(0)) && !holds("ifnotempty", "txn.a", false, None, text("")));
    assert_eq!(VarCond::named("ifnever"), None);
}
