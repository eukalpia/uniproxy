//! `hard-stop-after` and `close-spread-time` of the global section: `run.hard_stop_after` and
//! `run.close_spread`.

use super::logging::GlobalOpts;
use super::Ctx;
use crate::lexer::Word;
use crate::time::parse_ms;

/// Milliseconds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stop {
    pub hard: Option<u64>,
    pub spread: Option<Spread>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Spread {
    Over(u64),
    Never,
}

impl Stop {
    /// How long the process waits: at least a second longer than it spreads the closing. HAProxy
    /// waits without end when nothing is said, UniProxy `None`: its default.
    pub fn hard(&self) -> Option<u64> {
        let default = uniproxy_config::model::DEFAULT_HARD_STOP_AFTER.as_millis() as u64;
        match self.spread {
            Some(Spread::Over(t)) if t >= self.hard.unwrap_or(default) => Some(t.saturating_add(1000)),
            _ => self.hard,
        }
    }
}

pub fn global(g: &mut GlobalOpts, kw: &str, args: &[Word], line: usize, cx: &mut Ctx<'_>) -> bool {
    if !matches!(kw, "hard-stop-after" | "close-spread-time") {
        return false;
    }
    let [time] = args else {
        cx.diags.error(line, format!("{kw}: нужно одно время"));
        return true;
    };
    let spread = kw == "close-spread-time";
    if spread && time.is("infinite") {
        g.stop.spread = Some(Spread::Never);
        return true;
    }
    match parse_ms(&time.text) {
        Ok(ms) if spread => g.stop.spread = Some(Spread::Over(ms)),
        Ok(ms) => g.stop.hard = Some(ms),
        Err(e) => cx.diags.error(line, format!("{kw}: {e}")),
    }
    if spread && g.stop.hard().is_some() && g.stop.hard() != g.stop.hard {
        cx.diags.warn(line, "close-spread-time не меньше hard-stop-after: процесс подождёт на секунду дольше (run.hard_stop_after)");
    }
    true
}
