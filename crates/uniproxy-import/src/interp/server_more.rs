//! Server parameters that feed health checks, the pool and cookies. Values shared by the
//! backend are checked when the route is built.
//! `cookie`, `minconn`, `fastinter`, `downinter`, `init-state`, `check-sni`, `agent-*`,
//! `observe`, `error-limit`, `on-error`, `pool-max-conn`, `pool-purge-delay`, `strict-maxconn`,
//! `idle-ping`, `pool-conn-name`.

use super::cookie::valid_cookie_name;
use super::Ctx;
use crate::lexer::Word;
use crate::time;
use uniproxy_config::model::{InitState, ObserveMode, OnError};
use uniproxy_rules::LogFmt;

#[derive(Debug, Clone, Default)]
pub struct ServerMore {
    /// A statistics page shows the server: it is called there as here, and not as its address.
    pub keeps_name: bool,
    pub cookie: Option<String>,
    pub minconn: Option<u32>,
    pub fastinter: Option<u64>,
    pub downinter: Option<u64>,
    pub init_state: Option<InitState>,
    pub check_sni: Option<String>,
    /// `no-check-sni-auto`: the check does not go by the `Host` that it sends.
    pub no_check_sni_auto: bool,
    /// `check-ssl` / `no-check-ssl`: TLS for the checks (HAProxy); `None`: as the traffic.
    pub check_ssl: Option<bool>,
    /// `check-send-proxy` / `no-check-send-proxy`; `None`: as the traffic.
    pub check_send_proxy: Option<bool>,
    pub check_via_socks4: bool,
    /// `port` (HAProxy check port) and `addr` (check address): where the checks go.
    pub check_port: Option<u16>,
    pub check_addr: Option<std::net::IpAddr>,
    /// `check-proto h2` / `check-alpn h2` (true), `check-proto h1` / `check-alpn http/1.1` (false).
    pub check_h2: Option<bool>,
    pub agent_check: bool,
    pub agent_addr: Option<std::net::IpAddr>,
    pub agent_port: Option<u16>,
    pub agent_inter: Option<u64>,
    pub agent_send: Option<String>,
    pub observe: Option<ObserveMode>,
    pub error_limit: Option<u32>,
    pub on_error: Option<OnError>,
    /// `on-marked-down shutdown-sessions` and `on-marked-up shutdown-backup-sessions`.
    pub shutdown_when_down: bool,
    pub shutdown_backups_when_up: bool,
    pub pool_max_conn: Option<Option<u32>>,
    pub pool_purge_delay: Option<u64>,
    pub strict_maxconn: bool,
    /// `idle-ping`, in milliseconds.
    pub idle_ping: Option<u64>,
    /// `pool-conn-name`, as our format.
    pub pool_name: Option<String>,
}

pub(super) fn param(m: &mut ServerMore, opt: &str, args: &[Word], i: &mut usize, line: usize, cx: &mut Ctx<'_>) -> bool {
    let known = matches!(
        opt,
        "cookie" | "minconn" | "fastinter" | "downinter" | "init-state" | "check-sni" | "check-sni-auto" | "no-check-sni-auto" | "agent-check" | "no-agent-check" | "agent-addr" | "agent-port"
            | "agent-inter" | "agent-send" | "observe" | "error-limit" | "on-error" | "pool-max-conn" | "pool-purge-delay"
            | "check-ssl" | "no-check-ssl" | "check-send-proxy" | "no-check-send-proxy" | "check-via-socks4" | "port" | "addr"
            | "on-marked-down" | "on-marked-up" | "check-proto" | "check-alpn"
            | "strict-maxconn" | "idle-ping" | "pool-conn-name"
    );
    if !known {
        return false;
    }
    match opt {
        "strict-maxconn" => {
            m.strict_maxconn = true;
            return true;
        }
        "pool-conn-name" => {
            let v = super::server::next_value(args, i).unwrap_or_default();
            let format = format!("%[{v}]");
            match LogFmt::compile(&format, &cx.acls, false) {
                Ok(_) => m.pool_name = Some(format),
                Err(e) => cx.diags.error(line, format!("server: pool-conn-name {v}: {}", e.message)),
            }
            return true;
        }
        "agent-check" => {
            m.agent_check = true;
            return true;
        }
        "no-agent-check" => {
            m.agent_check = false;
            return true;
        }
        "check-sni-auto" | "no-check-sni-auto" => {
            m.no_check_sni_auto = opt == "no-check-sni-auto";
            return true;
        }
        "check-ssl" => {
            m.check_ssl = Some(true);
            return true;
        }
        "no-check-ssl" => {
            m.check_ssl = Some(false);
            return true;
        }
        "check-via-socks4" => {
            m.check_via_socks4 = true;
            return true;
        }
        "check-send-proxy" => {
            m.check_send_proxy = Some(true);
            return true;
        }
        "no-check-send-proxy" => {
            m.check_send_proxy = Some(false);
            return true;
        }
        _ => {}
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
        "on-marked-down" if v == "shutdown-sessions" => m.shutdown_when_down = true,
        "on-marked-down" => return Err(format!("on-marked-down \"{v}\": ожидалось shutdown-sessions")),
        "on-marked-up" if v == "shutdown-backup-sessions" => m.shutdown_backups_when_up = true,
        "on-marked-up" => return Err(format!("on-marked-up \"{v}\": ожидалось shutdown-backup-sessions")),
        "port" => m.check_port = Some(v.parse::<u16>().ok().filter(|p| *p >= 1).ok_or_else(|| format!("port \"{v}\": ожидался номер порта 1..65535"))?),
        "addr" => {
            m.check_addr = Some(
                v.trim_start_matches('[').trim_end_matches(']').parse().map_err(|_| format!("addr \"{v}\": ожидался IP-адрес проверки"))?,
            )
        }
        "check-proto" => {
            m.check_h2 = Some(match v {
                "h2" => true,
                "h1" => false,
                _ => return Err(format!("check-proto \"{v}\": ожидалось h1 или h2")),
            });
        }
        "check-alpn" => {
            let list: Vec<&str> = v.split(',').collect();
            m.check_h2 = Some(match list.as_slice() {
                ["http/1.1"] => false,
                protos if protos.iter().all(|p| matches!(*p, "h2" | "http/1.1")) && protos.contains(&"h2") => true,
                _ => return Err(format!("check-alpn \"{v}\": ожидалось http/1.1 или список с h2")),
            });
        }
        "agent-addr" => {
            m.agent_addr = Some(v.trim_start_matches('[').trim_end_matches(']').parse().map_err(|_| format!("agent-addr \"{v}\": ожидался IP-адрес агента"))?)
        }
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
        "idle-ping" => m.idle_ping = time::parse_ms_or_none(v).map_err(|e| format!("{opt}: {e}"))?,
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
