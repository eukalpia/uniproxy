//! Conditions: AND-groups of ACL terms, optionally negated, evaluated with short circuits.

use std::ops::Not as _;
use std::sync::Arc;

use super::acl::{Acl, Tri};

use crate::conv::{Effect, Scratch};
use crate::ctx::Ctx;

/// One term of a condition: an ACL, optionally negated.
#[derive(Clone)]
pub(super) struct Term {
    pub(super) negated: bool,
    pub(super) acl: Arc<Acl>,
}

/// A compiled condition: an OR of AND-groups of [`Term`]s, optionally inverted (`unless`).
#[derive(Clone)]
pub struct Condition {
    pub(super) groups: Vec<Vec<Term>>,
    pub(super) unless: bool,
}

impl Condition {
    /// Whether the condition can hold because a pattern is met by something that has many equivalent
    /// forms: the fetch that gives it. A rule that refuses then is easy to get around.
    pub fn met_by_many_forms(&self) -> Option<&'static str> {
        self.groups.iter().flatten().filter(|term| term.negated == self.unless).find_map(|term| term.acl.of_many_forms())
    }

    /// Tells `f` what the converters of this condition do besides their results.
    pub fn effects(&self, f: &mut dyn FnMut(Effect<'_>)) {
        self.groups.iter().flatten().for_each(|term| term.acl.effects(f));
    }

    /// Evaluates the condition. Does not allocate on the path of matching expressions.
    #[inline]
    pub fn eval(&self, ctx: &dyn Ctx, scratch: &mut Scratch) -> bool {
        let mut hit = false;
        for group in &self.groups {
            let mut all = true;
            for term in group {
                if term.acl.eval(ctx, scratch) == term.negated {
                    all = false;
                    break;
                }
            }
            if all {
                hit = true;
                break;
            }
        }
        hit != self.unless
    }

    /// Three-valued evaluation (Kleene logic over the terms): a `Fail` in an AND group, a `Pass`
    /// in the OR of groups, and `unless` are decisive; a `Miss` is kept while nothing decides.
    /// Agrees with [`Condition::eval`] whenever no fetch depends on data that may still change.
    pub fn eval_tri(&self, ctx: &dyn Ctx, scratch: &mut Scratch) -> Tri {
        let mut hit = Tri::Fail;
        let mut any_miss = false;
        for group in &self.groups {
            let mut all = Tri::Pass;
            for term in group {
                let t = term.acl.eval_tri(ctx, scratch);
                let t = if term.negated { t.not() } else { t };
                match t {
                    Tri::Fail => {
                        all = Tri::Fail;
                        break;
                    }
                    Tri::Miss => all = Tri::Miss,
                    Tri::Pass => {}
                }
            }
            match all {
                Tri::Pass => {
                    hit = Tri::Pass;
                    break;
                }
                Tri::Miss => any_miss = true,
                Tri::Fail => {}
            }
        }
        if hit != Tri::Pass && any_miss {
            hit = Tri::Miss;
        }
        if self.unless { hit.not() } else { hit }
    }
}
