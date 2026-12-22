//! ACL declarations, conditions and sample expressions (configuration.txt 7.1 - 7.4).
//!
//! Three grammars, all built on one word splitter:
//!
//! 1. Words (section 2.2): the configuration line is cut into words at unquoted blanks. Single
//!    quotes are strong, double quotes are weak, and `\` escapes. An unknown escape keeps its
//!    backslash, so `\.` in a regex reaches the regex engine intact.
//! 2. Sample expressions (7.3, 7.3.1): `fetch(args)[,converter(args)]*`. Arguments inside
//!    parentheses are a second quoting level (`regsub("a,b","c",g)`).
//! 3. ACL lines and conditions (7.1, 7.2): `acl <name> <criterion> [flags] [op] [values]`,
//!    and `if|unless` expressions of named ACLs, `{ anonymous }` blocks, `!`, `||`/`or`, and
//!    implicit AND.
//!
//! A compiled [`Condition`] evaluates without allocating when no converter builds new bytes.
//! A missing sample (the fetch returns nothing) makes its test false; `!` then makes the
//! term true. The documentation does not define this case explicitly.

mod parse;
mod registry;
mod expr;
mod acl;
mod build;
mod predefined;
mod condition;
mod set;

pub use parse::{ParseError, Word, split_words};
pub use registry::Registry;
pub use expr::Expr;
pub use acl::{Acl, Tri};
pub use predefined::is_predefined;
pub use condition::Condition;
pub use set::AclSet;
