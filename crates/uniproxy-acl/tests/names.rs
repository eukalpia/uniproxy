//! Frontends, backends and servers that a condition names.

use std::collections::{HashMap, HashSet};

use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::fact::{Fact, Of, Stage};
use uniproxy_acl::names::Names;
use uniproxy_acl::sample::Sample;

fn set() -> AclSet {
    let all = |names: &[&str]| names.iter().map(|&n| n.to_owned()).collect::<HashSet<_>>();
    AclSet::new().with_names(Names {
        frontends: all(&["http"]),
        backends: HashMap::from([("app".to_owned(), all(&["s1", "s2"])), ("img".to_owned(), all(&["s3"]))]),
    })
}

#[test]
fn a_name_must_be_there() {
    let s = set();
    for good in ["nbsrv(app) gt 1", "srv_conn(app/s1) gt 1", "srv_is_up(s3)", "fe_conn(http) gt 1", "nbsrv gt 1", "fe_req_rate gt 1"] {
        s.condition(&format!("{{ {good} }}")).unwrap_or_else(|e| panic!("{good}: {e}"));
    }
    for (bad, says) in [
        ("nbsrv(web) gt 1", "backend 'web'"),
        ("srv_conn(web/s1) gt 1", "backend 'web'"),
        ("srv_conn(app/s3) gt 1", "server 'app/s3'"),
        ("srv_is_up(s4)", "server 's4'"),
        ("fe_conn(https) gt 1", "frontend 'https'"),
    ] {
        let e = s.condition(&format!("{{ {bad} }}")).err().unwrap_or_else(|| panic!("accepted {bad}"));
        assert!(e.message.contains(says), "{bad}: {}", e.message);
    }
    // Nobody has said which names there are: they are not looked at.
    assert!(AclSet::new().condition("{ nbsrv(web) gt 1 }").is_ok());
}

#[test]
fn facts_are_passed_on() {
    let mut ctx = TestCtx::get("/");
    ctx.facts.push((Fact::BackendName, Sample::Str(b"app"[..].into())));
    ctx.facts.push((Fact::Timeout(Stage::Server, Of::Request), Sample::Int(3000)));
    ctx.facts.push((Fact::ServerVersion, Sample::Str(b"1.0"[..].into())));
    let holds = |cond: &str| set().condition(cond).unwrap_or_else(|e| panic!("{cond}: {e}")).eval(&ctx, &mut Scratch::default());
    assert!(holds("{ be_name app }") && holds("{ cur_server_timeout 3000 }"));
    assert!(holds("{ res.ver 1.0 }") && holds("{ capture.res.ver HTTP/1.0 }"));
    assert!(!holds("{ res.comp }") && !holds("{ be_server_timeout ge 0 }"));
    ctx.facts.push((Fact::Compression, Sample::Str(b"gzip"[..].into())));
    assert!(set().condition("{ res.comp }").unwrap().eval(&ctx, &mut Scratch::default()));
}
