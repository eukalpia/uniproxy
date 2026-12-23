//! The conditions of `set-var(<name>,<cond>...)` and of the `set-var` converter (configuration.txt
//! 7.3.1): whether a variable may take a new value.

use crate::ctx::Ctx;
use crate::sample::Sample;

/// A condition of `set-var(<name>,<cond>...)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VarCond {
    Exists,
    NotExists,
    Empty,
    NotEmpty,
    Set,
    NotSet,
    Gt,
    Lt,
}

impl VarCond {
    /// By its name in the configuration.
    pub fn named(name: &str) -> Option<VarCond> {
        Some(match name {
            "ifexists" => VarCond::Exists,
            "ifnotexists" => VarCond::NotExists,
            "ifempty" => VarCond::Empty,
            "ifnotempty" => VarCond::NotEmpty,
            "ifset" => VarCond::Set,
            "ifnotset" => VarCond::NotSet,
            "ifgt" => VarCond::Gt,
            "iflt" => VarCond::Lt,
            _ => return None,
        })
    }

    /// Whether the variable `name` may become `new`, by all of `conds`, as `ctx` knows it.
    pub fn all_hold(conds: &[VarCond], name: &str, new: &Sample<'_>, ctx: &dyn Ctx) -> bool {
        let (existed, current) = (ctx.var_existed(name), ctx.var(name));
        conds.iter().all(|c| c.holds(name, existed, current.as_ref(), new))
    }

    /// Whether the variable `name`, which is `current` now, may become `new`. `existed`: it has
    /// been set before, though it may be unset since. Those of the process exist from the start.
    pub fn holds(self, name: &str, existed: bool, current: Option<&Sample<'_>>, new: &Sample<'_>) -> bool {
        let existed = existed || current.is_some() || name.starts_with("proc.");
        // Only numbers are greater or less; the condition says nothing of anything else.
        let numbers = match (current, new) {
            (Some(Sample::Int(current)), Sample::Int(new)) => Some((*current, *new)),
            _ => None,
        };
        // A number, an address, yes or no are never empty.
        let empty = matches!(new, Sample::Str(b) | Sample::Bin(b) if b.is_empty());
        match self {
            VarCond::Exists => existed,
            VarCond::NotExists => !existed,
            VarCond::Set => current.is_some(),
            VarCond::NotSet => current.is_none(),
            VarCond::Empty => empty,
            VarCond::NotEmpty => !empty,
            VarCond::Gt => numbers.is_none_or(|(current, new)| current > new),
            VarCond::Lt => numbers.is_none_or(|(current, new)| current < new),
        }
    }
}
