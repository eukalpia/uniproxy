//! Tests for SPOE rule parsing, binding, question deduplication, variable scoping/permissions,
//! error/timing variables, `continue_on_error`, and `Vars` limits.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::sample::Sample;
use uniproxy_rules::spoe::{
    CompiledSpoeEngine, CompiledSpoeGroup, CompiledSpoeMessage, SpoeRegistry, scan_var_refs,
};
use uniproxy_rules::{
    AgentCall, AgentOutcome, Answer, Edits, Phase, Pos, Question, RuleSet, Suspend, TcpVerdict,
    Vars, Verdict,
};
use uniproxy_spoe::{Action as SpoeAction, Arg, Data, Message, Scope};

fn pos(line: u32) -> Pos {
    Pos { file: "test.yaml".into(), line }
}

fn build_engine(
    name: &str,
    prefix: &str,
    force_set_var: bool,
    continue_on_error: bool,
    register_var_names: &[&str],
    known_vars: &[&str],
) -> Arc<CompiledSpoeEngine> {
    let acls = AclSet::new();
    Arc::new(CompiledSpoeEngine {
        name: name.into(),
        var_prefix: prefix.into(),
        max_frame_size: 16_380,
        continue_on_error,
        force_set_var,
        set_on_error: Some("err".into()),
        set_process_time: Some("ptime".into()),
        set_total_time: Some("ttime".into()),
        register_var_names: register_var_names.iter().map(|s| (*s).to_owned()).collect(),
        known_vars: known_vars.iter().map(|s| (*s).to_owned()).collect(),
        messages: vec![
            CompiledSpoeMessage {
                name: "check-ip".into(),
                event: Some("on-frontend-http-request".into()),
                cond: None,
                args: vec![
                    ("ip".into(), acls.expr("src").unwrap()),
                    ("path".into(), acls.expr("path").unwrap()),
                ],
            },
            CompiledSpoeMessage {
                name: "only-post".into(),
                event: Some("on-http-response".into()),
                cond: Some(acls.condition("if { method POST }").unwrap()),
                args: vec![("m".into(), acls.expr("method").unwrap())],
            },
        ],
        groups: vec![
            CompiledSpoeGroup { name: "g-ip".into(), messages: vec![0] },
            CompiledSpoeGroup { name: "g-post".into(), messages: vec![1] },
        ],
    })
}

fn sample_ctx() -> TestCtx {
    TestCtx {
        src: Some("203.0.113.7:54321".parse().unwrap()),
        method: Some(b"GET".to_vec()),
        url: Some(b"/login".to_vec()),
        ..TestCtx::default()
    }
}

#[test]
fn send_spoe_group_parses_in_allowed_phases_and_rejects_others() {
    let acls = AclSet::new();
    for phase in [
        Phase::Request,
        Phase::Response,
        Phase::TcpRequestSession,
        Phase::TcpRequestContent,
        Phase::TcpResponseContent,
    ] {
        let set = RuleSet::parse(&[("send-spoe-group waf grp if { always_true }", pos(1))], &acls, phase)
            .unwrap_or_else(|e| panic!("should parse in {:?}: {e:?}", phase));
        assert!(set.leaves_state());
        let used: Vec<_> = set.spoe_groups_used().collect();
        assert_eq!(used.len(), 1);
        assert_eq!(used[0].0, "waf");
        assert_eq!(used[0].1, "grp");
    }

    for phase in [Phase::AfterResponse, Phase::TcpRequestConnection, Phase::QuicInitial] {
        let err = RuleSet::parse(&[("send-spoe-group waf grp", pos(2))], &acls, phase).unwrap_err();
        assert!(err[0].message.contains("not valid"), "phase {phase:?}: {}", err[0].message);
    }

    // Syntax errors: missing args, extra args, parenthesised arg.
    assert!(RuleSet::parse(&[("send-spoe-group waf", pos(3))], &acls, Phase::Request).is_err());
    assert!(RuleSet::parse(&[("send-spoe-group waf g extra", pos(4))], &acls, Phase::Request).is_err());
    assert!(RuleSet::parse(&[("send-spoe-group(x) waf g", pos(5))], &acls, Phase::Request).is_err());
}

#[test]
fn bind_spoe_rejects_unknown_engine_and_group_with_position() {
    let acls = AclSet::new();
    let engine = build_engine("iprep", "iprep", false, false, &[], &[]);
    let mut reg = SpoeRegistry::new();
    reg.insert(engine);

    let mut set = RuleSet::parse(
        &[
            ("send-spoe-group missing grp", pos(10)),
            ("send-spoe-group iprep nope", pos(11)),
        ],
        &acls,
        Phase::Request,
    )
    .unwrap();
    let errs = set.bind_spoe(&reg).unwrap_err();
    assert_eq!(errs.len(), 2);
    assert_eq!(errs[0].pos.line, 10);
    assert!(errs[0].message.contains("unknown SPOE engine 'missing'"));
    assert_eq!(errs[1].pos.line, 11);
    assert!(errs[1].message.contains("unknown SPOE group 'nope'"));
}

#[test]
fn implicit_event_runs_before_rules_and_sets_vars_seen_by_deny() {
    let acls = AclSet::new();
    let mut known = HashSet::new();
    let rule_line = "deny deny_status 403 if { var(txn.iprep.score) -m int gt 50 }";
    scan_var_refs(rule_line, "iprep", &mut known);
    assert!(known.contains("txn.iprep.score"));

    let engine = build_engine("iprep", "iprep", false, false, &[], &["txn.iprep.score"]);
    let mut set = RuleSet::parse(&[(rule_line, pos(1))], &acls, Phase::Request).unwrap();
    set.prepend_spoe_events(vec![(engine, "on-frontend-http-request", false)]);

    let ctx = sample_ctx();
    let mut scratch = Scratch::default();
    let mut edits = Edits::default();

    // First eval suspends with Question::Agent carrying encoded arguments.
    assert_eq!(set.eval(&ctx, &mut scratch, &mut edits), Verdict::Continue);
    assert_eq!(edits.suspended(), Some(Suspend::Lookup));
    assert_eq!(edits.resume_at(), 0);
    let q = edits.wanted().cloned().expect("question wanted");
    assert_eq!(
        q,
        Question::Agent {
            engine: "iprep".into(),
            call: AgentCall::Event("on-frontend-http-request".into()),
            messages: vec![Message {
                name: "check-ip".into(),
                args: vec![
                    Arg { name: "ip".into(), value: Data::Ipv4(Ipv4Addr::new(203, 0, 113, 7)) },
                    Arg { name: "path".into(), value: Data::String(b"/login".to_vec()) },
                ],
            }],
        }
    );

    // Feed answer back: rule 1 (`deny`) sees `txn.iprep.score = 80` and denies with 403.
    edits.learn(
        q,
        Answer::Agent {
            outcome: AgentOutcome::Actions(vec![SpoeAction::SetVar {
                scope: Scope::Txn,
                name: "score".into(),
                value: Data::Int32(80),
            }]),
            process_ms: 12,
        },
    );
    let start = edits.resume_at();
    let verdict = set.eval_from(&ctx, &mut scratch, &mut edits, start);
    assert!(matches!(verdict, Verdict::Respond(ref r) if r.status == 403));
    assert_eq!(edits.var("txn.iprep.score"), Some(&Sample::Int(80)));
    assert_eq!(edits.var("txn.iprep.ptime"), Some(&Sample::Int(12)));
    assert_eq!(edits.var("txn.iprep.ttime"), Some(&Sample::Int(12)));
}

#[test]
fn two_equal_questions_in_one_evaluation_are_answered_once() {
    let acls = AclSet::new();
    let engine = build_engine("iprep", "iprep", true, false, &[], &[]);
    let mut reg = SpoeRegistry::new();
    reg.insert(engine);

    let mut set = RuleSet::parse(
        &[
            ("send-spoe-group iprep g-ip", pos(1)),
            ("send-spoe-group iprep g-ip", pos(2)),
            ("set-header X-Score %[var(txn.iprep.score)]", pos(3)),
        ],
        &acls,
        Phase::Request,
    )
    .unwrap();
    set.bind_spoe(&reg).unwrap();

    let ctx = sample_ctx();
    let mut scratch = Scratch::default();
    let mut edits = Edits::default();

    let mut asks = 0;
    loop {
        let start = edits.resume_at();
        let verdict = set.eval_from(&ctx, &mut scratch, &mut edits, start);
        if edits.suspended() == Some(Suspend::Lookup) {
            let q = edits.wanted().cloned().unwrap();
            asks += 1;
            edits.learn(
                q,
                Answer::Agent {
                    outcome: AgentOutcome::Actions(vec![SpoeAction::SetVar {
                        scope: Scope::Txn,
                        name: "score".into(),
                        value: Data::Int32(42),
                    }]),
                    process_ms: 5,
                },
            );
        } else {
            assert_eq!(verdict, Verdict::Continue);
            break;
        }
    }
    assert_eq!(asks, 1, "two identical questions in one evaluation must suspend only once");
    assert_eq!(edits.var("txn.iprep.score"), Some(&Sample::Int(42)));
}

#[test]
fn variable_permissions_scopes_null_unset_and_63_byte_limit() {
    let acls = AclSet::new();
    let engine = build_engine(
        "eng",
        "pfx",
        false,
        false,
        &["registered"],
        &["txn.pfx.known", "sess.pfx.ip", "req.pfx.tag", "res.pfx.out", "proc.pfx.shared"],
    );
    let mut reg = SpoeRegistry::new();
    reg.insert(engine);

    let mut set = RuleSet::parse(
        &[
            ("set-var(txn.pfx.already) int(1)", pos(1)),
            ("send-spoe-group eng g-ip", pos(2)),
        ],
        &acls,
        Phase::Request,
    )
    .unwrap();
    set.bind_spoe(&reg).unwrap();

    let ctx = sample_ctx();
    let mut scratch = Scratch::default();
    let mut edits = Edits::default();

    assert_eq!(set.eval(&ctx, &mut scratch, &mut edits), Verdict::Continue);
    let q = edits.wanted().cloned().unwrap();
    let too_long_name = "a".repeat(60); // "txn.pfx." (8) + 60 = 68 > 63
    let huge_val = vec![b'X'; 20_000]; // exceeds vars::LONGEST (16 KiB)
    edits.learn(
        q,
        Answer::Agent {
            outcome: AgentOutcome::Actions(vec![
                // Allowed via known_vars across all 5 scopes:
                SpoeAction::SetVar { scope: Scope::Txn, name: "known".into(), value: Data::String(huge_val) },
                SpoeAction::SetVar { scope: Scope::Sess, name: "ip".into(), value: Data::Ipv4(Ipv4Addr::LOCALHOST) },
                SpoeAction::SetVar { scope: Scope::Req, name: "tag".into(), value: Data::Bool(true) },
                SpoeAction::SetVar { scope: Scope::Res, name: "out".into(), value: Data::Uint64(99) },
                SpoeAction::SetVar { scope: Scope::Proc, name: "shared".into(), value: Data::Int64(-7) },
                // Allowed via register_var_names:
                SpoeAction::SetVar { scope: Scope::Txn, name: "registered".into(), value: Data::Int32(5) },
                // Allowed via var_existed, then unset via Data::Null:
                SpoeAction::SetVar { scope: Scope::Txn, name: "already".into(), value: Data::Null },
                // Rejected (not registered, not known, force_set_var=false):
                SpoeAction::SetVar { scope: Scope::Txn, name: "sneaky".into(), value: Data::Int32(1) },
                SpoeAction::SetVar { scope: Scope::Proc, name: "sneaky_proc".into(), value: Data::Int32(1) },
                // Rejected (> 63 bytes total):
                SpoeAction::SetVar { scope: Scope::Txn, name: too_long_name.clone(), value: Data::Int32(1) },
            ]),
            process_ms: 3,
        },
    );
    let start = edits.resume_at();
    assert_eq!(set.eval_from(&ctx, &mut scratch, &mut edits, start), Verdict::Continue);

    // Truncated to 16 KiB (vars::LONGEST):
    match edits.var("txn.pfx.known") {
        Some(Sample::Str(bytes)) => assert_eq!(bytes.len(), 16 * 1024),
        other => panic!("expected truncated string, got {other:?}"),
    }
    assert_eq!(edits.var("sess.pfx.ip"), Some(&Sample::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST))));
    assert_eq!(edits.var("req.pfx.tag"), Some(&Sample::Bool(true)));
    assert_eq!(edits.var("res.pfx.out"), Some(&Sample::Int(99)));
    assert_eq!(edits.var("proc.pfx.shared"), Some(&Sample::Int(-7)));
    assert_eq!(edits.var("txn.pfx.registered"), Some(&Sample::Int(5)));
    assert_eq!(edits.var("txn.pfx.already"), None, "Data::Null must unset existing variable");
    assert_eq!(edits.var("txn.pfx.sneaky"), None, "unregistered var must be ignored");
    assert_eq!(edits.var("proc.pfx.sneaky_proc"), None, "unregistered proc var must be ignored");
    assert_eq!(edits.var(&format!("txn.pfx.{too_long_name}")), None, "> 63 byte var name must be ignored");

    // Verify Vars::keep also accepts and stores cleanly.
    let mut vars = Vars::default();
    vars.keep(&edits);
    assert_eq!(vars.get("txn.pfx.registered"), Some(Sample::Int(5)));
}

#[test]
fn force_set_var_allows_unregistered_names() {
    let acls = AclSet::new();
    let engine = build_engine("eng", "pfx", true, false, &[], &[]);
    let mut reg = SpoeRegistry::new();
    reg.insert(engine);

    let mut set = RuleSet::parse(&[("send-spoe-group eng g-ip", pos(1))], &acls, Phase::Request).unwrap();
    set.bind_spoe(&reg).unwrap();

    let ctx = sample_ctx();
    let mut scratch = Scratch::default();
    let mut edits = Edits::default();
    set.eval(&ctx, &mut scratch, &mut edits);
    let q = edits.wanted().cloned().unwrap();
    edits.learn(
        q,
        Answer::Agent {
            outcome: AgentOutcome::Actions(vec![SpoeAction::SetVar {
                scope: Scope::Txn,
                name: "dynamic".into(),
                value: Data::Int32(7),
            }]),
            process_ms: 1,
        },
    );
    let start = edits.resume_at();
    set.eval_from(&ctx, &mut scratch, &mut edits, start);
    assert_eq!(edits.var("txn.pfx.dynamic"), Some(&Sample::Int(7)));
}

#[test]
fn continue_on_error_off_disables_engine_and_on_keeps_running() {
    let acls = AclSet::new();
    let ctx = sample_ctx();

    // continue_on_error = false: error on call 1 disables call 2 (different group, so different Question).
    let eng_stop = build_engine("eng", "eng", true, false, &[], &[]);
    let mut reg = SpoeRegistry::new();
    reg.insert(eng_stop);
    let mut set = RuleSet::parse(
        &[
            ("send-spoe-group eng g-ip", pos(1)),
            ("set-method POST", pos(2)),
            ("send-spoe-group eng g-post", pos(3)),
        ],
        &acls,
        Phase::Request,
    )
    .unwrap();
    set.bind_spoe(&reg).unwrap();

    let mut scratch = Scratch::default();
    let mut edits = Edits::default();
    set.eval(&ctx, &mut scratch, &mut edits);
    let q1 = edits.wanted().cloned().unwrap();
    edits.learn(q1, Answer::Agent { outcome: AgentOutcome::Error(1), process_ms: 50 });
    let start = edits.resume_at();
    set.eval_from(&ctx, &mut scratch, &mut edits, start);
    // Must NOT suspend for rule 3 because engine is now disabled!
    assert_eq!(edits.suspended(), None);
    assert_eq!(edits.var("txn.eng.err"), Some(&Sample::Int(1)));
    assert!(edits.spoe().unwrap().disabled.iter().any(|e| e == "eng"));

    // continue_on_error = true: call 2 still runs and cumulative total_time adds up.
    let eng_cont = build_engine("eng", "eng", true, true, &[], &[]);
    let mut reg2 = SpoeRegistry::new();
    reg2.insert(eng_cont);
    let mut set2 = RuleSet::parse(
        &[
            ("send-spoe-group eng g-ip", pos(1)),
            ("set-method POST", pos(2)),
            ("send-spoe-group eng g-post", pos(3)),
        ],
        &acls,
        Phase::Request,
    )
    .unwrap();
    set2.bind_spoe(&reg2).unwrap();

    let mut edits2 = Edits::default();
    set2.eval(&ctx, &mut scratch, &mut edits2);
    let q1 = edits2.wanted().cloned().unwrap();
    edits2.learn(q1, Answer::Agent { outcome: AgentOutcome::Error(1), process_ms: 50 });
    let start = edits2.resume_at();
    set2.eval_from(&ctx, &mut scratch, &mut edits2, start);
    assert_eq!(edits2.suspended(), Some(Suspend::Lookup), "continue_on_error must run rule 3");
    let q2 = edits2.wanted().cloned().unwrap();
    edits2.learn(
        q2,
        Answer::Agent {
            outcome: AgentOutcome::Actions(vec![SpoeAction::SetVar {
                scope: Scope::Txn,
                name: "ok".into(),
                value: Data::Bool(true),
            }]),
            process_ms: 7,
        },
    );
    let start = edits2.resume_at();
    set2.eval_from(&ctx, &mut scratch, &mut edits2, start);
    assert_eq!(edits2.suspended(), None);
    assert_eq!(edits2.var("txn.eng.ok"), Some(&Sample::Bool(true)));
    assert_eq!(edits2.var("txn.eng.ptime"), Some(&Sample::Int(7)));
    assert_eq!(edits2.var("txn.eng.ttime"), Some(&Sample::Int(57)));
}

#[test]
fn empty_matching_messages_skips_notify_and_tcp_session_works() {
    let acls = AclSet::new();
    let engine = build_engine("eng", "eng", true, false, &[], &[]);
    let mut reg = SpoeRegistry::new();
    reg.insert(Arc::clone(&engine));

    // `g-post` has condition `if { method POST }`; ctx is GET -> 0 messages match -> no Suspend!
    let mut set = RuleSet::parse(&[("send-spoe-group eng g-post", pos(1))], &acls, Phase::Request).unwrap();
    set.bind_spoe(&reg).unwrap();
    let ctx = sample_ctx();
    let mut scratch = Scratch::default();
    let mut edits = Edits::default();
    assert_eq!(set.eval(&ctx, &mut scratch, &mut edits), Verdict::Continue);
    assert_eq!(edits.suspended(), None);

    // TCP session phase supports `send-spoe-group` and resumes cleanly.
    let mut tcp = RuleSet::parse(
        &[
            ("send-spoe-group eng g-ip", pos(1)),
            ("reject if { var(sess.eng.bad) -m bool }", pos(2)),
        ],
        &acls,
        Phase::TcpRequestSession,
    )
    .unwrap();
    tcp.bind_spoe(&reg).unwrap();
    let mut tcp_edits = Edits::default();
    assert_eq!(tcp.eval_tcp(&ctx, &mut scratch, &mut tcp_edits, true), TcpVerdict::NeedMoreData);
    assert_eq!(tcp_edits.suspended(), Some(Suspend::Lookup));
    let q = tcp_edits.wanted().cloned().unwrap();
    tcp_edits.learn(
        q,
        Answer::Agent {
            outcome: AgentOutcome::Actions(vec![SpoeAction::SetVar {
                scope: Scope::Sess,
                name: "bad".into(),
                value: Data::Bool(true),
            }]),
            process_ms: 2,
        },
    );
    assert_eq!(tcp.eval_tcp(&ctx, &mut scratch, &mut tcp_edits, true), TcpVerdict::Reject);
}

#[test]
fn frame_too_big_sets_error_code_3_without_suspending() {
    let acls = AclSet::new();
    let mut eng = (*build_engine("small", "small", true, false, &[], &[])).clone_for_test();
    eng.max_frame_size = 256;
    let mut reg = SpoeRegistry::new();
    reg.insert(Arc::new(eng));

    let mut set = RuleSet::parse(&[("send-spoe-group small g-ip", pos(1))], &acls, Phase::Request).unwrap();
    set.bind_spoe(&reg).unwrap();

    let mut ctx = sample_ctx();
    let mut url = vec![b'/'];
    url.extend(std::iter::repeat_n(b'a', 500));
    ctx.url = Some(url);
    let mut scratch = Scratch::default();
    let mut edits = Edits::default();
    assert_eq!(set.eval(&ctx, &mut scratch, &mut edits), Verdict::Continue);
    assert_eq!(edits.suspended(), None, "oversized frame must fail locally without suspending");
    assert_eq!(edits.var("txn.small.err"), Some(&Sample::Int(3)));
}

trait CloneForTest {
    fn clone_for_test(&self) -> CompiledSpoeEngine;
}

impl CloneForTest for CompiledSpoeEngine {
    fn clone_for_test(&self) -> CompiledSpoeEngine {
        let acls = AclSet::new();
        CompiledSpoeEngine {
            name: self.name.clone(),
            var_prefix: self.var_prefix.clone(),
            max_frame_size: self.max_frame_size,
            continue_on_error: self.continue_on_error,
            force_set_var: self.force_set_var,
            set_on_error: self.set_on_error.clone(),
            set_process_time: self.set_process_time.clone(),
            set_total_time: self.set_total_time.clone(),
            register_var_names: self.register_var_names.clone(),
            known_vars: self.known_vars.clone(),
            messages: vec![CompiledSpoeMessage {
                name: "check-ip".into(),
                event: Some("on-frontend-http-request".into()),
                cond: None,
                args: vec![
                    ("ip".into(), acls.expr("src").unwrap()),
                    ("path".into(), acls.expr("path").unwrap()),
                ],
            }],
            groups: vec![CompiledSpoeGroup { name: "g-ip".into(), messages: vec![0] }],
        }
    }
}
