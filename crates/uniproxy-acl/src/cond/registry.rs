//! The fetch and converter tables that names are resolved against.

use crate::conv::{self, ConvDef};
use crate::fetch::{self, FetchDef};

// ---------------------------------------------------------------------------------------------
// Registry.
// ---------------------------------------------------------------------------------------------

/// The fetch and converter tables a compiler resolves names against. Defaults to the crate's
/// static tables; tests add stand-ins with [`Registry::with_fetch`].
#[derive(Clone, Default)]
pub struct Registry {
    pub(super) fetches: Vec<&'static FetchDef>,
    pub(super) convs: Vec<&'static ConvDef>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a fetch that takes precedence over the static table.
    pub fn with_fetch(mut self, def: &'static FetchDef) -> Self {
        self.fetches.push(def);
        self
    }

    /// Adds a converter that takes precedence over the static table.
    pub fn with_conv(mut self, def: &'static ConvDef) -> Self {
        self.convs.push(def);
        self
    }

    pub fn fetch(&self, name: &str) -> Option<&'static FetchDef> {
        self.fetches
            .iter()
            .copied()
            .find(|d| d.name == name)
            .or_else(|| fetch::lookup(name))
    }

    /// Whether `def` is of the static table, whose arguments are described there.
    pub(super) fn is_builtin(&self, def: &'static FetchDef) -> bool {
        !self.fetches.iter().any(|d| std::ptr::eq(*d, def))
    }

    pub fn conv(&self, name: &str) -> Option<&'static ConvDef> {
        self.convs
            .iter()
            .copied()
            .find(|d| d.name == name)
            .or_else(|| conv::lookup(name))
    }
}
