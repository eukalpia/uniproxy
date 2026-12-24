//! `http_err_codes` and `http_fail_codes` of the top level: which status codes count as errors and
//! failures (HAProxy `http-err-codes` and `http-fail-codes`).

use crate::error::Diags;
use crate::model::{DEFAULT_ERR_CODES, DEFAULT_FAIL_CODES, StatusCodes};
use crate::syntax::Node;

use super::util::text;

/// The arguments are the words of one string, `"400-499 -450 +500"`: each one is applied in
/// order, from the default set.
pub(super) fn decode_codes(d: &mut Diags, node: &Node, default: StatusCodes) -> Option<StatusCodes> {
    let text = text(d, node)?;
    let mut codes = default;
    for arg in text.split_whitespace() {
        if let Err(why) = codes.apply(arg) {
            d.err(node.pos, why, Some("например \"400-499 -450 +500\"".into()));
            return None;
        }
    }
    Some(codes)
}

/// The default for `http_err_codes`.
pub(super) const ERR: StatusCodes = DEFAULT_ERR_CODES;
/// The default for `http_fail_codes`.
pub(super) const FAIL: StatusCodes = DEFAULT_FAIL_CODES;
