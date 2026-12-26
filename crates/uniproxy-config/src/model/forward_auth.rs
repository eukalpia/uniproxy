//! `forward_auth`: a service is asked about each request before it goes on.

use super::route::RuleText;

/// The `forward_auth` of a site or of a route.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum AuthUse {
    /// The key is not there: a route does as its site does.
    #[default]
    Unset,
    /// `off`: nobody is asked, also when the site says otherwise.
    Off,
    On(ForwardAuth),
}

/// Who is asked, and what is taken from the answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardAuth {
    /// The name of the route whose servers are asked.
    pub route: RuleText,
    /// Path and query of the question. `/` by default.
    pub uri: String,
    /// The fields of a good answer that the request goes on with, in lower case. What the client has sent
    /// under these names never goes on.
    pub copy_headers: Vec<String>,
}
