//! `stats` of a route.

use std::fmt::Write;

use uniproxy_config::model::{Shown, StatsPage};

use super::quote;
use crate::time::format_ms;

/// The value of `stats:`, in one line.
pub(super) fn page(p: &StatsPage) -> String {
    let mut out = format!("{{uri: {}", quote(&p.uri));
    if let Some(title) = &p.title {
        let _ = write!(out, ", title: {}", quote(title));
    }
    for (key, shown) in [("description", &p.description), ("node", &p.node)] {
        match shown {
            Shown::No => {}
            Shown::Own => _ = write!(out, ", {key}: true"),
            Shown::Text(t) => _ = write!(out, ", {key}: {}", quote(t)),
        }
    }
    if let Some(refresh) = p.refresh {
        let _ = write!(out, ", refresh: {}", quote(&format_ms(refresh.as_millis() as u64)));
    }
    for (key, texts) in [("scope", p.scope.iter().map(String::as_str).collect::<Vec<_>>()), ("admin", p.admin.iter().map(|c| c.text.as_str()).collect())] {
        if !texts.is_empty() {
            let _ = write!(out, ", {key}: [{}]", texts.iter().map(|t| quote(t)).collect::<Vec<_>>().join(", "));
        }
    }
    for (key, on) in [("version", p.version), ("legends", p.legends), ("public", p.public)] {
        if on {
            let _ = write!(out, ", {key}: true");
        }
    }
    out.push('}');
    out
}
