//! Sample fetches (HAProxy 7.3.2–7.3.6). Contract shared by the whole crate:
//!
//! ```text
//! pub struct FetchDef { pub name: &'static str, pub args: ArgSpec, pub out: Kind, pub f: FetchFn }
//! pub type FetchFn = for<'c> fn(&'c dyn Ctx, &[Arg]) -> Option<Sample<'c>>;
//! pub fn lookup(name: &str) -> Option<&'static FetchDef>;   // exact name, e.g. "hdr", "req.hdr"
//! ```
//!
//! Implemented by the fetch agent; this file is a placeholder so the crate compiles.

use crate::ctx::Ctx;
use crate::sample::{Arg, Kind, Sample};

/// Argument shape of a fetch or converter, checked at config load.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgSpec {
    None,
    /// Up to `max` arguments; the first `min` are required.
    Some { min: u8, max: u8 },
}

pub type FetchFn = for<'c> fn(&'c dyn Ctx, &[Arg]) -> Option<Sample<'c>>;

pub struct FetchDef {
    pub name: &'static str,
    pub args: ArgSpec,
    pub out: Kind,
    pub f: FetchFn,
}

/// Finds a fetch by its exact HAProxy name.
pub fn lookup(name: &str) -> Option<&'static FetchDef> {
    TABLE.iter().find(|d| d.name == name)
}

static TABLE: &[FetchDef] = &[];
