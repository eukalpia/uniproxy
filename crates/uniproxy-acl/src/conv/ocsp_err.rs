//! `ocsp_check_err_str` (configuration.txt 7.3.1): the message of an OCSP check error code, as
//! HAProxy's `do-ocsp-request` stores it in its reason variable. The codes and messages are the
//! table of that action; 0 and an unknown code give the empty string.

use std::borrow::Cow;

use super::{Prepared, Scratch};
use crate::ctx::Ctx;
use crate::sample::Sample;

static MESSAGES: &[&str] = &[
    "",
    "OCSP verification failed",
    "OCSP unknown cert",
    "OCSP response(s) invalid",
    "OCSP response signature verification failure",
    "OCSP response not yet valid (contains a date in the future)",
    "OCSP response has expired",
    "no OCSP response available for certificate or responder unreachable",
    "unable to get issuer certificate",
    "CID mismatch",
    "Memory allocation failed",
    "Timeout",
];

/// The message of an OCSP check error code; the empty string for 0 and for a code not listed.
pub(super) fn c_ocsp_check_err_str<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Sample::Int(code) = s else { return None };
    let message = usize::try_from(code).ok().and_then(|i| MESSAGES.get(i)).copied().unwrap_or("");
    Some(Sample::Str(Cow::Borrowed(message.as_bytes())))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the converter returns for a code, as text.
    fn text(code: i64) -> String {
        match MESSAGES.get(usize::try_from(code).unwrap_or(usize::MAX)) {
            Some(m) => m.to_string(),
            None => String::new(),
        }
    }

    #[test]
    fn codes_have_the_messages_of_the_action_and_others_are_empty() {
        assert_eq!(MESSAGES.len(), 12);
        assert_eq!(text(0), "");
        assert_eq!(text(6), "OCSP response has expired");
        assert_eq!(text(11), "Timeout");
        assert_eq!(text(12), "");
        assert_eq!(text(-1), "");
    }
}
