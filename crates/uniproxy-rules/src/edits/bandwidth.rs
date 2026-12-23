//! The bandwidth limits that rules put a stream under (`set-bandwidth-limit`).

use std::sync::Arc;

use uniproxy_pace::{Limit, Rate};

use super::Edits;

/// A limit for the stream that the rules ran for.
#[derive(Debug, Clone)]
pub struct Bandwidth {
    pub limit: Arc<Limit>,
    /// The rate of this stream, where the limit is for each one by itself.
    pub rate: Rate,
    /// Whom the stream shares the limit with: all that have the same key.
    pub key: Vec<u8>,
}

impl Edits {
    /// The bandwidth limits that hold from now on, in the order in which the rules named them
    /// first.
    pub fn bandwidth(&self) -> &[Bandwidth] {
        &self.bandwidth
    }

    /// The last rule for a limit is the one that counts.
    pub(crate) fn set_bandwidth(&mut self, new: Bandwidth) {
        match self.bandwidth.iter_mut().find(|b| Arc::ptr_eq(&b.limit, &new.limit)) {
            Some(old) => *old = new,
            None => self.bandwidth.push(new),
        }
    }
}
