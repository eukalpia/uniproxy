//! `replace`: texts in the place of others in the bodies of answers.

use super::route::RuleText;

/// The `replace` of a site or of a route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplaceUse {
    /// `off`: nothing, also when the site says otherwise.
    Off,
    On(Replace),
}

/// What is replaced, and in which answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replace {
    /// Texts that every body begins and ends with. A text, or a log format, as those in `strings`.
    pub before: Option<RuleText>,
    pub after: Option<RuleText>,
    /// Empty only beside one of the two.
    pub strings: Vec<Replacement>,
    /// Types of content (`text/html`, `text/*`), in lower case. `[text/html]` by default.
    pub types: Vec<String>,
    /// `A` to `Z` in the strings are the same as `a` to `z`.
    pub ignore_case: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replacement {
    pub from: String,
    /// A text, or a log format if it has an expression in it (`%[...]`).
    pub to: RuleText,
    /// Only the first one in an answer.
    pub once: bool,
}

impl Replacement {
    /// Whether `to` is a format, which every answer gives another value.
    pub fn is_format(&self) -> bool {
        is_format(&self.to)
    }
}

/// Whether a text of `replace` is a format.
pub fn is_format(text: &RuleText) -> bool {
    text.text.contains("%[")
}
