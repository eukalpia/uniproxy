//! The strong validator of one representation. It is derived from the modification time, the
//! length and the coding, so that a precompressed variant has an ETag of its own.

use crate::answer::Found;
use crate::coding::Coding;

pub(crate) struct Validator {
    /// The opaque part, without the quotes. Hex digits, '-' and the coding token.
    pub(crate) inner: String,
}

impl Validator {
    pub(crate) fn of(found: &Found<'_>) -> Self {
        // A negative time (before 1970) is written as its two's complement, which is unique too.
        let mut inner = format!("{:x}-{:x}-{:x}", found.modified as u64, found.nanos, found.len);
        if let Some(coding) = found.coding {
            inner.push('-');
            inner.push_str(Coding::token(coding));
        }
        Validator { inner }
    }

    /// The header form: a strong entity tag.
    pub(crate) fn etag(&self) -> String {
        format!("\"{}\"", self.inner)
    }
}
