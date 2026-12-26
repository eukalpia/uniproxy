//! Block `log_profiles`: the lines that `do-log profile <name>` writes.

use crate::error::Diags;
use crate::model::*;
use crate::syntax::Node;

use super::log::decode_profile_format;
use super::util::{block, bool_value, fields, get};

const KEYS: [&str; 5] = ["tag", "http_request", "http_response", "http_after_response", "steps"];
const LINE_KEYS: [&str; 2] = ["drop", "format"];

/// `log_profiles: { <name>: { http_request: { drop: true }, http_response: { format: "%ci" } } }`.
pub(super) fn decode_log_profiles(d: &mut Diags, node: &Node) -> Option<Vec<(String, LogProfile)>> {
    let mut out: Vec<(String, LogProfile)> = Vec::new();
    for item in block(d, node)? {
        let Some(entries) = fields(d, &item.value, &KEYS) else { continue };
        let mut profile = LogProfile::default();
        if let Some(e) = get(entries, "tag") {
            profile.tag = super::log::decode_log_tag(d, &e.value);
        }
        for key in &KEYS[1..4] {
            let Some(e) = get(entries, key) else { continue };
            let Some(line) = decode_line(d, &e.value) else { continue };
            match *key {
                "http_request" => profile.request = Some(line),
                "http_response" => profile.response = Some(line),
                _ => profile.after_response = Some(line),
            }
        }
        if let Some(e) = get(entries, "steps") {
            decode_steps(d, &e.value, &mut profile);
        }
        if out.iter().any(|(name, _)| *name == item.key) {
            d.err(item.key_pos, format!("log_profiles \"{}\" уже объявлен", item.key), None);
            continue;
        }
        out.push((item.key.clone(), profile));
    }
    Some(out)
}

/// `steps: { accept: {...}, any: {...} }`: each step once, and not the same as a key above.
fn decode_steps(d: &mut Diags, node: &Node, profile: &mut LogProfile) {
    let keys: Vec<&str> = LogStep::ALL.iter().map(|s| s.key()).collect();
    let Some(entries) = fields(d, node, &keys) else { return };
    for step in LogStep::ALL {
        let Some(e) = get(entries, step.key()) else { continue };
        let Some(line) = decode_line(d, &e.value) else { continue };
        let already = match step {
            LogStep::HttpReq => profile.request.is_some(),
            LogStep::HttpRes => profile.response.is_some(),
            LogStep::HttpAfterRes => profile.after_response.is_some(),
            _ => profile.steps.iter().any(|(s, _)| *s == step),
        };
        if already {
            d.err(e.key_pos, format!("log_profiles: шаг \"{}\" задан дважды", step.key()), None);
            continue;
        }
        match step {
            LogStep::HttpReq => profile.request = Some(line),
            LogStep::HttpRes => profile.response = Some(line),
            LogStep::HttpAfterRes => profile.after_response = Some(line),
            _ => profile.steps.push((step, line)),
        }
    }
}

fn decode_line(d: &mut Diags, node: &Node) -> Option<ProfileLine> {
    let entries = fields(d, node, &LINE_KEYS)?;
    let drop = match get(entries, "drop") {
        Some(e) => bool_value(d, &e.value)?,
        None => false,
    };
    let format = match get(entries, "format") {
        Some(e) => Some(decode_profile_format(d, &e.value, &["httplog", "httpslog", "clf", "tcplog"])?),
        None => None,
    };
    Some(ProfileLine { drop, format })
}
