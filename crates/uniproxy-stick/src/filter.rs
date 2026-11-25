//! `show table` data filters: `data.<type> <op> <value>`, with HAProxy's operator names
//! (`eq ne lt le gt ge`). Several conditions are ANDed.

use crate::data::DataType;
use crate::error::FilterError;
use crate::stick::StickEntry;

/// Comparison operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// Equal.
    Eq,
    /// Not equal.
    Ne,
    /// Less than.
    Lt,
    /// Less than or equal.
    Le,
    /// Greater than.
    Gt,
    /// Greater than or equal.
    Ge,
}

impl Op {
    /// The operator with HAProxy's name, `eq`, `ne`, `lt`, `le`, `gt` or `ge`.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "eq" => Op::Eq,
            "ne" => Op::Ne,
            "lt" => Op::Lt,
            "le" => Op::Le,
            "gt" => Op::Gt,
            "ge" => Op::Ge,
            _ => return None,
        })
    }

    fn holds(self, lhs: i128, rhs: i128) -> bool {
        match self {
            Op::Eq => lhs == rhs,
            Op::Ne => lhs != rhs,
            Op::Lt => lhs < rhs,
            Op::Le => lhs <= rhs,
            Op::Gt => lhs > rhs,
            Op::Ge => lhs >= rhs,
        }
    }
}

/// One `data.<type>[(index)] <op> <value>` condition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Condition {
    /// The data type.
    pub ty: DataType,
    /// Element index for arrays, 0 for scalars.
    pub index: u32,
    /// The comparison.
    pub op: Op,
    /// The value to compare with.
    pub value: i128,
}

/// A conjunction of conditions. An entry matches if every condition holds. An entry that
/// does not store a tested type does not match.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Filter {
    /// The conditions.
    pub conditions: Vec<Condition>,
}

impl Filter {
    /// A filter from conditions.
    pub fn new(conditions: Vec<Condition>) -> Self {
        Self { conditions }
    }

    /// Parses `field op value` triples, as given after `show table <name>`.
    /// `field` is `data.<type>` or `data.<type>(<index>)`.
    pub fn parse(args: &[&str]) -> Result<Self, FilterError> {
        if args.is_empty() || !args.len().is_multiple_of(3) {
            return Err(FilterError::Arity);
        }
        let mut conditions = Vec::with_capacity(args.len() / 3);
        for triple in args.chunks(3) {
            conditions.push(Condition::parse(triple[0], triple[1], triple[2])?);
        }
        Ok(Self { conditions })
    }

    /// Whether `entry` satisfies every condition at time `now`.
    pub fn matches(&self, entry: &StickEntry, now: u64) -> bool {
        self.conditions.iter().all(|c| {
            entry
                .get_elem(c.ty, c.index, now)
                .is_some_and(|v| c.op.holds(v.as_i128(), c.value))
        })
    }
}

impl Condition {
    /// Parses one condition: `data.<type>` or `data.<type>(<index>)`, an operator, a value.
    pub fn parse(field: &str, op: &str, value: &str) -> Result<Self, FilterError> {
        let rest = field
            .strip_prefix("data.")
            .ok_or_else(|| FilterError::UnknownField(field.to_owned()))?;
        let (name, index) = match rest.split_once('(') {
            Some((name, tail)) => {
                let idx = tail
                    .strip_suffix(')')
                    .and_then(|i| i.parse::<u32>().ok())
                    .ok_or_else(|| FilterError::UnknownField(field.to_owned()))?;
                (name, idx)
            }
            None => (rest, 0),
        };
        let ty =
            DataType::from_name(name).ok_or_else(|| FilterError::UnknownField(field.to_owned()))?;
        let op = Op::parse(op).ok_or_else(|| FilterError::UnknownOp(op.to_owned()))?;
        let value: i128 = value
            .parse()
            .map_err(|_| FilterError::BadValue(value.to_owned()))?;
        Ok(Self {
            ty,
            index,
            op,
            value,
        })
    }
}
