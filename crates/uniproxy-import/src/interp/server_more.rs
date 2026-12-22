//! Server parameters that feed health checks, the pool and cookies. Values shared by the
//! backend are checked when the route is built.
//! `cookie`, `minconn`, `fastinter`, `downinter`, `init-state`, `check-sni`, `agent-*`,
//! `observe`, `error-limit`, `on-error`, `pool-max-conn`, `pool-purge-delay`.

use super::cookie::valid_cookie_name;
use super::Ctx;
use crate::lexer::Word;
use crate::time;
use uniproxy_config::model::{InitState, ObserveMode, OnError};

#[derive(Debug, Clone, Default)]
pub struct ServerMore {
    pub cookie: Option<String>,
    pub minconn: Option<u32>,
    pub fastinter: Option<u64>,
    pub downinter: Option<u64>,
    pub init_state: Option<InitState>,
    pub check_sni: Option<String>,
    pub agent_check: bool,
    pub agent_port: Option<u16>,
    pub agent_inter: Option<u64>,
    pub agent_send: Option<String>,
    pub observe: Option<ObserveMode>,
    pub error_limit: Option<u32>,
    pub on_error: Option<OnError>,
    pub pool_max_conn: Option<Option<u32>>,
    pub pool_purge_delay: Option<u64>,
}

pub(super) fn param(m: &mut ServerMore, opt: &str, args: &[Word], i: &mut usize, line: usize, cx: &mut Ctx<'_>) -> bool {
    let known = matches!(
        opt,
        "cookie" | "minconn" | "fastinter" | "downinter" | "init-state" | "check-sni" | "agent-check" | "agent-port"
            | "agent-inter" | "agent-send" | "observe" | "error-limit" | "on-error" | "pool-max-conn" | "pool-purge-delay"
    );
    if !known {
        return false;
    }
    if opt == "agent-check" {
        m.agent_check = true;
        return true;
    }
    let Some(w) = args.get(*i) else {
        cx.diags.error(line, format!("server: {opt} без значения"));
        return true;
    };
    *i += 1;
    if let Err(msg) = set_value(m, opt, &w.text) {
        cx.diags.error(line, format!("server: {msg}"));
    }
    true
}

fn set_value(m: &mut ServerMore, opt: &str, v: &str) -> Result<(), String> {
    match opt {
        "cookie" => {
            if !valid_cookie_name(v) {
                return Err(format!("cookie сервера \"{v}\" недопустим: буквы, цифры, _, - и . до 64 символов"));
            }
            m.cookie = Some(v.to_string());
        }
        "minconn" => m.minconn = Some(parse_count(v, "minconn")?),
        "fastinter" => m.fastinter = Some(parse_ms(v, opt)?),
        "downinter" => m.downinter = Some(parse_ms(v, opt)?),
        "init-state" => {
            m.init_state = Some(match v {
                "up" => InitState::Up,
                "down" => InitState::Down,
                "fully-up" => InitState::FullyUp,
                "fully-down" => InitState::FullyDown,
                _ => return Err(format!("init-state \"{v}\": ожидалось up, down, fully-up или fully-down")),
            });
        }
        "check-sni" => m.check_sni = Some(v.to_string()),
        "agent-port" => {
            m.agent_port = Some(v.parse::<u16>().ok().filter(|p| *p >= 1).ok_or_else(|| format!("agent-port \"{v}\" неверный"))?);
        }
        "agent-inter" => m.agent_inter = Some(parse_ms(v, opt)?),
        "agent-send" => m.agent_send = Some(v.to_string()),
        "observe" => {
            m.observe = Some(match v {
                "layer4" => ObserveMode::Layer4,
                "layer7" => ObserveMode::Layer7,
                _ => return Err(format!("observe \"{v}\": ожидалось layer4 или layer7")),
            });
        }
        "error-limit" => {
            let n = parse_count(v, opt)?;
            if n < 1 {
                return Err("error-limit: ожидалось число не меньше 1".into());
            }
            m.error_limit = Some(n);
        }
        "on-error" => {
            m.on_error = Some(match v {
                "fastinter" => OnError::FastInter,
                "fail-check" => OnError::FailCheck,
                "sudden-death" => OnError::SuddenDeath,
                "mark-down" => OnError::MarkDown,
                _ => return Err(format!("on-error \"{v}\": ожидалось fastinter, fail-check, sudden-death или mark-down")),
            });
        }
        "pool-max-conn" => {
            m.pool_max_conn = Some(match v.parse::<i64>() {
                Ok(-1) => None,
                Ok(n) if (0..=i64::from(u32::MAX)).contains(&n) => Some(n as u32),
                _ => return Err(format!("pool-max-conn \"{v}\": ожидалось -1 или число от 0")),
            });
        }
        "pool-purge-delay" => m.pool_purge_delay = Some(parse_ms(v, opt)?),
        _ => {}
    }
    Ok(())
}

fn parse_ms(v: &str, opt: &str) -> Result<u64, String> {
    time::parse_ms(v).map_err(|e| format!("{opt}: {e}"))
}

fn parse_count(v: &str, opt: &str) -> Result<u32, String> {
    v.parse::<u32>().map_err(|_| format!("{opt}: ожидалось целое число, получено \"{v}\""))
}
