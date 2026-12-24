//! `fc_rtt` and its kin: what the system knows of the way to the client and to the server.

use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::fact::{Fact, Path};
use uniproxy_acl::sample::Sample;

fn holds(ctx: &TestCtx, cond: &str) -> bool {
    AclSet::new().condition(cond).unwrap_or_else(|e| panic!("{cond}: {e}")).eval(ctx, &mut Scratch::default())
}

fn knowing(facts: &[(Fact, i64)]) -> TestCtx {
    let mut ctx = TestCtx::get("/");
    ctx.facts.extend(facts.iter().map(|&(fact, n)| (fact, Sample::Int(n))));
    ctx
}

#[test]
fn times_are_in_milliseconds_unless_asked_otherwise() {
    let ctx = knowing(&[
        (Fact::ClientPath(Path::Rtt), 1499),
        (Fact::ClientPath(Path::RttVar), 1500),
        (Fact::ServerPath(Path::Rtt), 499),
        (Fact::ServerPath(Path::RttVar), 20_000),
    ]);
    for cond in ["fc_rtt 1", "fc_rtt(ms) 1", "fc_rtt(us) 1499", "fc_rttvar 2", "bc_rtt 0", "bc_rtt(us) 499", "bc_rttvar 20"] {
        assert!(holds(&ctx, &format!("{{ {cond} }}")), "{cond}");
    }
}

#[test]
fn another_unit_is_refused() {
    for bad in ["fc_rtt(s)", "fc_rttvar(ns)", "bc_rtt(1)", "bc_rttvar(us,ms)", "fc_lost(us)"] {
        assert!(AclSet::new().condition(&format!("{{ {bad} gt 1 }}")).is_err(), "{bad}");
    }
}

#[test]
fn each_number_is_its_own() {
    let all = [
        ("fc_unacked", Path::Unacked),
        ("fc_sacked", Path::Sacked),
        ("fc_lost", Path::Lost),
        ("fc_retrans", Path::Retrans),
        ("fc_fackets", Path::Fackets),
        ("fc_reordering", Path::Reordering),
    ];
    let known: Vec<_> = all.iter().zip(1..).map(|(&(_, which), n)| (Fact::ClientPath(which), n)).collect();
    let ctx = knowing(&known);
    for ((name, _), n) in all.iter().zip(1..) {
        assert!(holds(&ctx, &format!("{{ {name} {n} }}")), "{name}");
        assert!(!holds(&knowing(&[]), &format!("{{ {name} ge 0 }}")), "{name} of a system that does not tell");
    }
}

#[test]
fn the_first_packet_is_bytes() {
    let mut ctx = TestCtx::get("/");
    ctx.facts.push((Fact::ClientSyn, Sample::Bin(b"\x45\x00"[..].into())));
    assert!(holds(&ctx, "{ fc_saved_syn,hex 4500 }") && holds(&ctx, "{ fc_saved_syn -m len 2 }"));
}
