//! The actions that ask somebody else: `do-resolve`, `do-ocsp-request`, and SPOE calls.
//! The rules wait for the answer when it is not known yet (see [`Edits::wanted`]).

use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx;
use uniproxy_acl::fact::Fact;
use uniproxy_acl::sample::Sample;

use crate::edits::{AgentCall, Answer, EditedCtx, Edits, Lookup, Question, Suspend};
use crate::rule::{Action, ResolveArg};
use crate::spoe;

/// Runs `action`, rule `index`, if it is one of these: whether the evaluation stops at it until the
/// answer is there. `None`: it is another action.
pub(super) fn ask(
    action: &Action,
    index: usize,
    ctx: &dyn Ctx,
    scratch: &mut Scratch,
    edits: &mut Edits,
    mode: spoe::SpoeMode,
) -> Option<bool> {
    let stops = act(action, index, ctx, scratch, edits, mode)?;
    // The expressions of a rule that waits for an answer are not evaluated again, those of one that
    // waits for anything else are: what their converters have written counts once.
    edits.settle(!stops || edits.suspended() == Some(Suspend::Lookup));
    Some(stops)
}

fn act(
    action: &Action,
    index: usize,
    ctx: &dyn Ctx,
    scratch: &mut Scratch,
    edits: &mut Edits,
    mode: spoe::SpoeMode,
) -> Option<bool> {
    match action {
        Action::SpoeEvent { engine, event, messages, once_per_session } => {
            return Some(spoe::eval_call(
                engine,
                AgentCall::Event((*event).to_owned()),
                messages,
                *once_per_session,
                index,
                ctx,
                scratch,
                edits,
                mode,
            ));
        }
        Action::SpoeGroup { group, bound, .. } => {
            let Some((engine, group_idx)) = bound else {
                return Some(false);
            };
            let messages = &engine.groups[*group_idx].messages;
            return Some(spoe::eval_call(
                engine,
                AgentCall::Group(group.clone()),
                messages,
                false,
                index,
                ctx,
                scratch,
                edits,
                mode,
            ));
        }
        _ => {}
    }
    let waited = match action {
        Action::Resolve(arg) => edits.take_answered(|q| matches!(q, Question::Address(l) if l.resolvers == arg.resolvers && l.ipv4_first == arg.ipv4_first)),
        _ => None,
    };
    if let (Action::Resolve(arg), Some(answer)) = (action, waited) {
        if let Answer::Address(Some(ip)) = answer {
            edits.set_var(&arg.var, Some(Sample::Ip(ip)));
        }
        return Some(false);
    }
    let question = match action {
        Action::Resolve(arg) => {
            let may_change = matches!(mode, spoe::SpoeMode::Tcp { may_change: true });
            let (name, changing) = lookup_of(arg, ctx, scratch, edits, may_change);
            if ctx.undecided() {
                edits.suspend(Suspend::Answer, index);
                return Some(true);
            }
            // As for the other actions: the name is not all here yet, and `inspect-delay` is not over.
            if changing {
                return Some(true);
            }
            name.map(Question::Address)
        }
        Action::CheckCert { .. } => ctx.ssl_client_cert().map(|cert| Question::Revocation { cert: cert.to_vec(), chain: chain(ctx) }),
        _ => return None,
    };
    let answer = question.as_ref().and_then(|q| edits.answer_to(q)).cloned();
    match (action, question, answer) {
        (_, Some(question), None) => {
            edits.want(question);
            edits.suspend(Suspend::Lookup, index);
            return Some(true);
        }
        (Action::Resolve(arg), _, Some(Answer::Address(Some(ip)))) => edits.set_var(&arg.var, Some(Sample::Ip(ip))),
        (Action::CheckCert { status, reason }, _, answer) => {
            let (standing, code) = match answer {
                Some(Answer::Revocation { standing, reason }) => (standing, reason),
                // There is no certificate.
                _ => ("inapplicable", 0),
            };
            edits.set_var(status, Some(Sample::Str(standing.as_bytes().into())));
            if let Some(reason) = reason {
                edits.set_var(reason, Some(Sample::Int(code.into())));
            }
        }
        _ => {}
    }
    Some(false)
}

/// What `do-resolve` looks up: the name that its expression gives, and whether that may still change with the bytes that
/// come. `None` when it gives none, and then nothing is set and nothing is waited for.
fn lookup_of(arg: &ResolveArg, ctx: &dyn Ctx, scratch: &mut Scratch, edits: &Edits, may_change: bool) -> (Option<Lookup>, bool) {
    let view = EditedCtx::new(ctx, edits).with_may_change(may_change);
    let (sample, changing) = arg.expr.eval_with_change(&view, scratch);
    let name = match sample {
        Some(Sample::Str(text)) => String::from_utf8(text.into_owned()).ok(),
        _ => None,
    };
    (name.map(|name| Lookup { resolvers: arg.resolvers.clone(), name, ipv4_first: arg.ipv4_first }), changing)
}

fn chain(ctx: &dyn Ctx) -> Option<Vec<u8>> {
    match ctx.fact(Fact::ClientChain)? {
        Sample::Bin(der) => Some(der.into_owned()),
        _ => None,
    }
}
