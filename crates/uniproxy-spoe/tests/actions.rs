//! ACK actions (SPOE.txt 3.4): set-var and unset-var, scopes, and the variable-name rule.

use crate::common;

use common::{VARINT_16384, agent_hello_frame, frame, string};
use uniproxy_spoe::{
    Action, ClientConfig, ClientSession, Data, Event, Message, Scope, StatusCode, decode_ack,
    is_valid_var_name,
};

fn ready() -> ClientSession {
    let mut s = ClientSession::new(ClientConfig::default()).unwrap();
    let _ = s.take_outbound();
    let ev = s.feed(&agent_hello_frame("2.0", &VARINT_16384, "pipelining"));
    assert!(matches!(ev.as_slice(), [Event::Ready(_)]));
    s.notify(
        1,
        1,
        &[Message {
            name: "m".into(),
            args: vec![],
        }],
    )
    .unwrap();
    s
}

/// Payload of an ACK with the given raw action bytes.
fn ack_payload(actions: &[u8]) -> Vec<u8> {
    actions.to_vec()
}

fn set_var(scope: u8, name: &str, value: &[u8]) -> Vec<u8> {
    let mut v = vec![0x01, 0x03, scope];
    v.extend(string(name));
    v.extend_from_slice(value);
    v
}

fn unset_var(scope: u8, name: &str) -> Vec<u8> {
    let mut v = vec![0x02, 0x02, scope];
    v.extend(string(name));
    v
}

#[test]
fn var_name_rule_matches_the_documented_alphabet() {
    for ok in ["a", "A.Z_9", "txn.score", "x.y.z", "_", "0", "a1_b2.c3"] {
        assert!(is_valid_var_name(ok.as_bytes()), "{ok} should be valid");
    }
    for bad in [
        "", "a b", "a-b", "a;b", "x/y", "é", "a\0", "a\n", "a:b", "a$",
    ] {
        assert!(
            !is_valid_var_name(bad.as_bytes()),
            "{bad:?} should be invalid"
        );
    }
}

#[test]
fn all_five_scopes_decode() {
    let mut p = Vec::new();
    for (scope, _) in [
        (0u8, "proc"),
        (1, "sess"),
        (2, "txn"),
        (3, "req"),
        (4, "res"),
    ] {
        p.extend(set_var(scope, "v", &[0x00]));
    }
    let batch = decode_ack(&ack_payload(&p)).unwrap();
    let scopes: Vec<Scope> = batch
        .actions
        .iter()
        .map(|a| match a {
            Action::SetVar { scope, .. } => *scope,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        scopes,
        vec![Scope::Proc, Scope::Sess, Scope::Txn, Scope::Req, Scope::Res]
    );
}

#[test]
fn unset_var_decodes_with_two_arguments() {
    let batch = decode_ack(&unset_var(0, "gone")).unwrap();
    assert_eq!(
        batch.actions,
        vec![Action::UnsetVar {
            scope: Scope::Proc,
            name: "gone".into()
        }]
    );
}

#[test]
fn set_var_with_null_value_is_kept_as_null() {
    // HAProxy treats a NULL value in set-var as an unset of the variable (flt_spoe.c).
    let batch = decode_ack(&set_var(2, "v", &[0x00])).unwrap();
    assert_eq!(
        batch.actions,
        vec![Action::SetVar {
            scope: Scope::Txn,
            name: "v".into(),
            value: Data::Null
        }]
    );
}

#[test]
fn invalid_variable_names_are_ignored_and_counted() {
    let mut p = Vec::new();
    p.extend(set_var(2, "good", &[0x03, 0x01]));
    p.extend(set_var(2, "bad name", &[0x03, 0x01]));
    p.extend(set_var(2, "", &[0x03, 0x01]));
    p.extend(unset_var(2, "x-y"));
    p.extend(set_var(2, "also.good", &[0x03, 0x02]));
    let batch = decode_ack(&ack_payload(&p)).unwrap();
    assert_eq!(batch.invalid_names, 3);
    let names: Vec<&str> = batch
        .actions
        .iter()
        .map(|a| match a {
            Action::SetVar { name, .. } | Action::UnsetVar { name, .. } => name.as_str(),
        })
        .collect();
    assert_eq!(names, vec!["good", "also.good"]);
}

#[test]
fn invalid_names_reach_the_session_stats_and_do_not_fail_the_frame() {
    let mut s = ready();
    let mut p = set_var(2, "no good", &[0x03, 0x01]);
    p.extend(set_var(2, "ok", &[0x03, 0x01]));
    let events = s.feed(&frame(103, common::FIN, 1, 1, &p));
    assert_eq!(
        events,
        vec![Event::Ack {
            stream_id: 1,
            frame_id: 1,
            actions: vec![Action::SetVar {
                scope: Scope::Txn,
                name: "ok".into(),
                value: Data::Uint32(1)
            }],
        }]
    );
    assert_eq!(s.stats().invalid_var_names, 1);
}

#[test]
fn unknown_action_type_is_skipped_by_its_argument_count() {
    // type 9 with two typed arguments (a uint32 and a string), then a valid set-var.
    let mut p = vec![0x09, 0x02, 0x03, 0x05, 0x08, 0x01, b'x'];
    p.extend(set_var(2, "after", &[0x03, 0x07]));
    let batch = decode_ack(&p).unwrap();
    assert_eq!(batch.unknown, 1);
    assert_eq!(
        batch.actions,
        vec![Action::SetVar {
            scope: Scope::Txn,
            name: "after".into(),
            value: Data::Uint32(7)
        }]
    );
}

#[test]
fn unknown_scope_is_ignored_and_counted() {
    let mut p = set_var(7, "v", &[0x03, 0x01]);
    p.extend(set_var(0, "kept", &[0x03, 0x01]));
    let batch = decode_ack(&p).unwrap();
    assert_eq!(batch.unknown, 1);
    assert_eq!(batch.actions.len(), 1);
}

#[test]
fn set_var_with_two_arguments_is_malformed() {
    // SET-VAR requires exactly 3 arguments.
    let p = vec![0x01, 0x02, 0x02, 0x01, b'v', 0x03, 0x01];
    assert!(decode_ack(&p).is_err());
    let mut s = ready();
    let events = s.feed(&frame(103, common::FIN, 1, 1, &p));
    assert!(
        matches!(events.as_slice(), [Event::Error { status, .. }] if *status == StatusCode::INVALID)
    );
}

#[test]
fn unset_var_with_three_arguments_is_malformed() {
    let p = vec![0x02, 0x03, 0x02, 0x01, b'v', 0x03, 0x01];
    assert!(decode_ack(&p).is_err());
}

#[test]
fn action_arguments_are_typed_data_except_the_scope_and_name() {
    // A value of a reserved type (10) inside SET-VAR is malformed.
    let p = vec![0x01, 0x03, 0x02, 0x01, b'v', 0x0A];
    assert!(decode_ack(&p).is_err());
}
