//! Agent check (HAProxy `agent-check`): the reply grammar and its effect on a server.
//!
//! The agent answers with one line of words separated by spaces or commas, `#` starts a
//! comment: `up`, `down`, `fail`, `stopped`, `ready`, `drain`, `maint`, `NN%` (weight as a
//! percentage of the configured weight), `maxconn:N`. Unknown words are ignored, as in
//! HAProxy. Parsing never panics: any bytes give `Ok` or `Err`.

use crate::lb::{AdminState, Server};

/// Longest reply read from an agent (bytes). Longer replies are cut off.
pub const REPLY_LIMIT: usize = 256;

/// Health state the agent reports (`up`, or `down`/`fail`/`stopped`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentState {
    Up,
    Down,
}

/// A parsed agent reply. Absent fields leave the server's setting unchanged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentReply {
    pub state: Option<AgentState>,
    pub admin: Option<AdminState>,
    /// Weight as a percentage of the configured weight, `0..=100`.
    pub weight_percent: Option<u16>,
    pub maxconn: Option<u32>,
}

/// Why a reply was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentError {
    /// Not UTF-8 text.
    NotText,
    /// A `NN%` word with a number out of `0..=100`, or not a number.
    BadPercent(String),
    /// A `maxconn:N` word with a bad number.
    BadMaxconn(String),
}

/// Parses one agent reply. Words are case-insensitive. Later words override earlier ones.
pub fn parse_reply(bytes: &[u8]) -> Result<AgentReply, AgentError> {
    let text = std::str::from_utf8(bytes).map_err(|_| AgentError::NotText)?;
    let line = text.split('#').next().unwrap_or("");
    let mut out = AgentReply::default();
    for word in line.split(|c: char| c.is_whitespace() || c == ',').filter(|w| !w.is_empty()) {
        let lower = word.to_ascii_lowercase();
        match lower.as_str() {
            "up" => out.state = Some(AgentState::Up),
            "down" | "fail" | "stopped" => out.state = Some(AgentState::Down),
            "ready" => out.admin = Some(AdminState::Ready),
            "drain" => out.admin = Some(AdminState::Drain),
            "maint" => out.admin = Some(AdminState::Maint),
            _ => {
                if let Some(num) = lower.strip_prefix("maxconn:") {
                    let n = num.parse::<u32>().map_err(|_| AgentError::BadMaxconn(word.to_string()))?;
                    out.maxconn = Some(n);
                } else if let Some(num) = lower.strip_suffix('%') {
                    let p = num
                        .parse::<u16>()
                        .ok()
                        .filter(|p| *p <= 100)
                        .ok_or_else(|| AgentError::BadPercent(word.to_string()))?;
                    out.weight_percent = Some(p);
                }
                // Other words: ignored, as HAProxy does for unknown agent keywords.
            }
        }
    }
    Ok(out)
}

/// Applies a reply to `server`: up or down (the server gets traffic only when its checks and
/// its agent both allow it), weight (percent of the configured weight), admin state and
/// `maxconn`.
pub fn apply(server: &Server, reply: &AgentReply) {
    if let Some(state) = reply.state {
        server.set_agent_up(state == AgentState::Up);
    }
    // `disable agent`: a weight or a drain from the agent is ignored, so that set weight stays.
    let heeded = server.agent_enabled();
    if let (true, Some(p)) = (heeded, reply.weight_percent) {
        // Rounded up: only 0% takes a server out of rotation. (HAProxy rounds down, so 50% of
        // the default weight 1 would stop all traffic to it.)
        let w = (u32::from(server.initial_weight) * u32::from(p)).div_ceil(100);
        server.set_weight(w as u16);
    }
    if let Some(n) = reply.maxconn {
        server.set_max_connections(n);
    }
    if let (true, Some(admin)) = (heeded, reply.admin) {
        server.set_admin_state(admin);
    }
}
