//! `mirror`: other servers get a copy of the requests of a route.

use std::time::Duration;

use super::global::ByteSize;
use super::route::RuleText;

/// Who gets the copies, and of what.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mirror {
    /// The name of the route whose servers get them. Servers that stand in `to` have a route of their own
    /// ([`Route::for_copies`](super::Route)).
    pub route: RuleText,
    /// Of so many requests in a million there is a copy.
    pub sample: u32,
    /// The copy has the body of the request. Without it, it says that there is none.
    pub body: bool,
    /// Of a request with a larger body there is no copy.
    pub max_body: ByteSize,
    /// So long a copy may take, from the first try to connect to the end of the answer.
    pub timeout: Duration,
    /// So many copies may be on their way at a time, in the whole process. Of the others there is none.
    pub max_copies: u32,
}
