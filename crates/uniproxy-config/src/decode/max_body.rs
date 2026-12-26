//! `max_body` of sites and routes.

use crate::error::Diags;
use crate::model::MaxBody;
use crate::syntax::Node;
use crate::value::{self, ValueError};

use super::util::typed;

/// A size, or `off`.
pub(super) fn decode_max_body(d: &mut Diags, node: &Node) -> Option<MaxBody> {
    typed(d, node, |s| match s {
        "off" => Ok(MaxBody::Off),
        _ => value::parse_size(s).map(MaxBody::Of).map_err(|e| {
            let sizes = e.hint.unwrap_or_else(|| "размер, например 10m".into());
            ValueError { hint: Some(format!("{sizes}; off — без ограничения")), ..e }
        }),
    })
}
