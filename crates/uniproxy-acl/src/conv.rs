//! Converters (HAProxy 7.3.1). Contract:
//!
//! ```text
//! pub struct ConvDef { pub name: &'static str, pub args: ArgSpec, pub input: &'static [Kind], pub out: Kind, pub f: ConvFn }
//! pub type ConvFn = for<'s> fn(Sample<'s>, &[Arg], &mut Scratch) -> Option<Sample<'s>>;
//! pub fn lookup(name: &str) -> Option<&'static ConvDef>;
//! ```
//!
//! Implemented by the matcher/converter agent; placeholder so the crate compiles.

use crate::fetch::ArgSpec;
use crate::sample::{Arg, Kind, Sample};

/// Reusable buffer for converters that build new bytes.
#[derive(Debug, Default)]
pub struct Scratch {
    pub buf: Vec<u8>,
}

pub type ConvFn = for<'s> fn(Sample<'s>, &[Arg], &mut Scratch) -> Option<Sample<'s>>;

pub struct ConvDef {
    pub name: &'static str,
    pub args: ArgSpec,
    pub input: &'static [Kind],
    pub out: Kind,
    pub f: ConvFn,
}

pub fn lookup(name: &str) -> Option<&'static ConvDef> {
    TABLE.iter().find(|d| d.name == name)
}

static TABLE: &[ConvDef] = &[];
