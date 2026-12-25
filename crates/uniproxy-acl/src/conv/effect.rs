//! What a converter does besides giving its result. Only rules have a place for it, so it is asked
//! about when the configuration is compiled: [`crate::cond::AclSet::rule_expr`] takes an expression
//! with effects, [`crate::cond::AclSet::expr`] refuses it.

use super::Data;
use super::when::Test;

/// One effect of a converter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect<'a> {
    /// `set-var` and `unset-var`: the variable.
    Var(&'a str),
    /// `capture-req` and `capture-res`: the slot, of the request or of the response.
    Capture { response: bool, id: usize },
    /// `debug`: a line of the log.
    Debug,
}

impl Effect<'_> {
    /// The converter that has the effect, as an error names it.
    pub fn converter(&self) -> &'static str {
        match self {
            Effect::Var(_) => "set-var and unset-var",
            Effect::Capture { response: false, .. } => "capture-req",
            Effect::Capture { response: true, .. } => "capture-res",
            Effect::Debug => "debug",
        }
    }
}

impl Data {
    /// Tells `f` the effects of the converter with this state.
    pub(crate) fn effects(&self, f: &mut dyn FnMut(Effect<'_>)) {
        match self {
            Data::VarWrite { name, .. } => f(Effect::Var(name)),
            Data::AeadSeal { tag, .. } => f(Effect::Var(tag)),
            Data::CaptureWrite { response, id } => f(Effect::Capture { response: *response, id: *id }),
            Data::Debug { .. } => f(Effect::Debug),
            // `when(acl,<name>)` evaluates the ACL, whose converters have theirs.
            Data::When(spec) => {
                if let Test::Acl(acl) = &spec.test {
                    acl.effects(f);
                }
            }
            _ => {}
        }
    }
}
