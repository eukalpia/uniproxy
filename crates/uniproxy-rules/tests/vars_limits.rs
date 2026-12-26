//! `tune.vars.*`: what the limits count, and what becomes of a variable for which there is no room.

use std::sync::{Mutex, MutexGuard, PoisonError};

use uniproxy_acl::sample::Sample;
use uniproxy_rules::Vars;
use uniproxy_rules::vars::{Limits, set_limits};

/// What a variable takes without a text.
const ENTRY: usize = 80;

/// The limits are of the process, so one test at a time has them.
struct Limited(#[allow(dead_code)] MutexGuard<'static, ()>);

fn limited(limits: Limits) -> Limited {
    static TURN: Mutex<()> = Mutex::new(());
    let turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    set_limits(limits);
    Limited(turn)
}

impl Drop for Limited {
    fn drop(&mut self) {
        set_limits(Limits::default());
    }
}

fn text(len: usize) -> Option<Sample<'static>> {
    Some(Sample::Str(vec![b'x'; len].into()))
}

const FALSE: Option<Sample<'static>> = Some(Sample::Bool(false));

#[test]
fn a_text_that_finds_no_room_is_false_until_there_is_some() {
    let _limited = limited(Limits { txn: 2 * ENTRY + 20, ..Limits::default() });
    let mut t = Vars::default();
    t.put("txn.a", text(20));
    t.put("txn.b", text(1));
    assert_eq!((t.get("txn.a"), t.get("txn.b")), (text(20), FALSE));
    t.put("txn.a", text(19));
    t.put("txn.b", text(1));
    assert_eq!((t.get("txn.a"), t.get("txn.b")), (text(19), text(1)));
}

#[test]
fn the_old_text_makes_room_for_the_new_one() {
    let _limited = limited(Limits { txn: ENTRY + 30, ..Limits::default() });
    let mut t = Vars::default();
    for (len, kept) in [(20, text(20)), (30, text(30)), (31, FALSE), (30, text(30))] {
        t.put("txn.a", text(len));
        assert_eq!(t.get("txn.a"), kept, "{len}");
    }
}

#[test]
fn a_variable_without_room_for_itself_does_not_come_into_being() {
    let _limited = limited(Limits { txn: 2 * ENTRY - 1, ..Limits::default() });
    let mut t = Vars::default();
    t.put("txn.a", Some(Sample::Int(1)));
    t.put("txn.b", Some(Sample::Int(2)));
    assert_eq!((t.get("txn.a"), t.get("txn.b")), (Some(Sample::Int(1)), None));
    t.put("txn.a", None);
    t.put("txn.b", Some(Sample::Int(2)));
    assert_eq!((t.get("txn.a"), t.get("txn.b")), (None, Some(Sample::Int(2))));
}

#[test]
fn what_a_transaction_has_counts_for_its_session_until_it_ends() {
    let _limited = limited(Limits { sess: 2 * ENTRY + 20, ..Limits::default() });
    let (mut session, mut t) = (Vars::default(), Vars::default());
    t.put_in(Some(&mut session), "txn.a", text(20));
    session.put("sess.x", text(1));
    assert_eq!(session.get("sess.x"), FALSE);
    t.put_in(Some(&mut session), "txn.b", Some(Sample::Int(1)));
    assert_eq!(t.get("txn.b"), None);
    session.forget(&t);
    session.put("sess.x", text(ENTRY + 20));
    assert_eq!(session.get("sess.x"), text(ENTRY + 20));
}

#[test]
fn those_of_the_request_and_the_response_have_a_limit_within_the_transaction() {
    let _limited = limited(Limits { reqres: ENTRY + 5, txn: 3 * ENTRY, ..Limits::default() });
    let mut t = Vars::default();
    t.put("res.a", text(5));
    t.put("res.b", text(1));
    t.put("txn.c", text(ENTRY - 5));
    t.put("txn.d", text(1));
    assert_eq!((t.get("res.a"), t.get("res.b")), (text(5), None));
    assert_eq!((t.get("txn.c"), t.get("txn.d")), (text(ENTRY - 5), None));
}

#[test]
fn a_health_check_has_a_limit_of_its_own() {
    let _limited = limited(Limits { check: ENTRY + 5, ..Limits::default() });
    let mut v = Vars::default();
    v.put("check.a", text(6));
    v.put("txn.a", text(6));
    assert_eq!((v.get("check.a"), v.get("txn.a")), (FALSE, text(6)));
}

#[test]
fn the_global_limit_is_for_the_variables_of_all_and_what_is_dropped_makes_room() {
    for limits in [Limits { global: 2 * ENTRY, ..Limits::default() }, Limits { proc: 2 * ENTRY, ..Limits::default() }] {
        let _limited = limited(limits);
        let (mut a, mut b) = (Vars::default(), Vars::default());
        a.put("txn.x", text(20));
        b.put("sess.y", Some(Sample::Int(1)));
        assert_eq!(b.get("sess.y"), None);
        drop(a);
        b.put("sess.y", text(ENTRY));
        assert_eq!(b.get("sess.y"), text(ENTRY));
    }
}

/// A rule names the variable with a value from the request, so the process table must not grow past
/// its limit by way of a rule either; the runtime API and a rule's `set-var` share the one table.
#[test]
fn a_rule_cannot_add_process_names_beyond_the_table() {
    use uniproxy_rules::vars::MAX_PROCESS_NAMES;
    let _limited = limited(Limits::default());
    let mut rule = Vars::default();
    for i in 0..MAX_PROCESS_NAMES {
        rule.put(&format!("proc.n{i}"), Some(Sample::Int(i as i64)));
    }
    rule.put("proc.one_more", Some(Sample::Int(1)));
    assert_eq!(rule.get("proc.one_more"), None);
    assert_eq!(rule.get("proc.n0"), Some(Sample::Int(0)));
    for i in 0..MAX_PROCESS_NAMES {
        rule.put(&format!("proc.n{i}"), None);
    }
}

#[test]
fn enabling_a_global_limit_after_variables_exist_does_not_underflow_accounting() {
    let _limited = limited(Limits::default());
    let mut before = Vars::default();
    before.put("txn.old", text(100));
    set_limits(Limits { global: 2 * ENTRY, ..Limits::default() });
    drop(before);
    let mut after = Vars::default();
    after.put("txn.new", text(10));
    assert_eq!(after.get("txn.new"), text(10));
}

/// A connection of TCP keeps the variables of all scopes in one place.
#[test]
fn all_that_a_session_keeps_counts_for_it() {
    let _limited = limited(Limits { sess: 2 * ENTRY, ..Limits::default() });
    for scope in ["txn", "req", "res", "sess"] {
        let mut session = Vars::default();
        session.put(&format!("{scope}.a"), Some(Sample::Int(1)));
        session.put(&format!("{scope}.b"), text(1));
        session.put(&format!("{scope}.c"), Some(Sample::Int(1)));
        let kept = ["a", "b", "c"].map(|name| session.get(&format!("{scope}.{name}")));
        assert_eq!(kept, [Some(Sample::Int(1)), FALSE, None], "{scope}");
    }
}

#[test]
fn the_variables_of_a_check_do_not_count_for_a_session() {
    let _limited = limited(Limits { sess: 1, ..Limits::default() });
    let mut check = Vars::default();
    check.put("check.a", text(100));
    assert_eq!(check.get("check.a"), text(100));
}
