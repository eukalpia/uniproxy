//! ACL tests and ACLs: the OR of their declarations, and the three-valued result.

use std::sync::Arc;

use super::expr::Expr;

use crate::conv::{Effect, Scratch};
use crate::ctx::Ctx;
use crate::fetch::Volatility;
use crate::pattern::PatternSet;

// ---------------------------------------------------------------------------------------------
// ACLs.
// ---------------------------------------------------------------------------------------------

#[derive(Clone)]
pub(super) enum TestBody {
    Const(bool),
    Match { expr: Expr, set: Arc<PatternSet> },
}

/// One test of an ACL: an expression and the pattern list it is matched against.
#[derive(Clone)]
pub(super) struct Test {
    pub(super) body: TestBody,
}

impl Test {
    #[inline]
    fn eval(&self, ctx: &dyn Ctx, scratch: &mut Scratch) -> bool {
        match &self.body {
            TestBody::Const(b) => *b,
            TestBody::Match { expr, set } => expr.eval_any(ctx, scratch, &mut |s| set.matches(s)),
        }
    }

    /// Three-valued form of [`Test::eval`] (acl.c `acl_exec_cond`, `ACL_TEST_MISS`): a match is
    /// a pass; a non-match, or a missing sample, of data that may still change is a miss.
    fn eval_tri(&self, ctx: &dyn Ctx, scratch: &mut Scratch) -> Tri {
        match &self.body {
            TestBody::Const(b) => Tri::from(*b),
            TestBody::Match { expr, set } => {
                if expr.volatility() == Volatility::Stable {
                    return Tri::from(expr.eval_any(ctx, scratch, &mut |s| set.matches(s)));
                }
                let (matched, changing) = expr.eval_any_with_change(ctx, scratch, &mut |s| set.matches(s));
                if matched {
                    Tri::Pass
                } else if changing {
                    Tri::Miss
                } else {
                    Tri::Fail
                }
            }
        }
    }
}

/// A named or anonymous ACL: the OR of its declarations.
#[derive(Clone, Default)]
pub struct Acl {
    pub(super) tests: Vec<Test>,
}

impl std::fmt::Debug for Acl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Acl({} tests)", self.tests.len())
    }
}

/// Fetches of what a request asks for: one thing can be written there in many ways (case,
/// percent-encoding, `//`, `/./`), so a pattern that is not met proves nothing (7.5).
const MANY_FORMS: &[&str] = &["path", "pathq", "query", "url", "url_param", "urlp", "urlp_val", "base", "baseq", "capture.req.uri"];

impl Acl {
    /// A fetch of this ACL whose value has many equivalent forms, if it says something that one of its patterns is met
    /// (`is_met`), or that none is.
    pub(super) fn of_many_forms(&self, is_met: bool) -> Option<&'static str> {
        self.tests.iter().find_map(|test| match &test.body {
            TestBody::Match { expr, .. } => match expr.named_acls() {
                Some(named) => named.iter().find_map(|(negated, acl)| acl.of_many_forms(is_met != *negated)),
                None => MANY_FORMS.iter().find(|name| is_met && **name == expr.fetch_name()).copied(),
            },
            TestBody::Const(_) => None,
        })
    }

    /// Tells `f` what the converters of this ACL do besides their results.
    pub fn effects(&self, f: &mut dyn FnMut(Effect<'_>)) {
        for test in &self.tests {
            if let TestBody::Match { expr, .. } = &test.body {
                expr.effects(f);
            }
        }
    }

    #[inline]
    pub fn eval(&self, ctx: &dyn Ctx, scratch: &mut Scratch) -> bool {
        self.tests.iter().any(|t| t.eval(ctx, scratch))
    }

    /// Whether its answer may still change while the context's buffer fills.
    pub(super) fn reads_the_buffer(&self) -> bool {
        self.tests.iter().any(|t| matches!(&t.body, TestBody::Match { expr, .. } if expr.volatility() != Volatility::Stable))
    }

    /// Three-valued OR of the declarations: a pass wins, then a miss.
    pub(super) fn eval_tri(&self, ctx: &dyn Ctx, scratch: &mut Scratch) -> Tri {
        let mut any_miss = false;
        for t in &self.tests {
            match t.eval_tri(ctx, scratch) {
                Tri::Pass => return Tri::Pass,
                Tri::Miss => any_miss = true,
                Tri::Fail => {}
            }
        }
        if any_miss { Tri::Miss } else { Tri::Fail }
    }
}

/// The result of a condition while its data may still change: `Miss` means "not decided yet"
/// (HAProxy `ACL_TEST_MISS`), and the caller waits for more data or the final call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tri {
    Pass,
    Fail,
    Miss,
}

/// Negation. A miss stays a miss.
impl std::ops::Not for Tri {
    type Output = Tri;
    fn not(self) -> Tri {
        match self {
            Tri::Pass => Tri::Fail,
            Tri::Fail => Tri::Pass,
            Tri::Miss => Tri::Miss,
        }
    }
}

impl From<bool> for Tri {
    fn from(b: bool) -> Tri {
        if b { Tri::Pass } else { Tri::Fail }
    }
}
