//! Actions about time and retries: `set-timeout`, `set-retries`, `disable-l7-retry`, `pause`
//! and `wait-for-body`.

use std::time::Duration;

use uniproxy_acl::cond::Word;

use super::stick::stick_value;
use super::words::{parse_bytes, parse_time};
use super::{Cx, PResult, perr};
use crate::edits::{MOST_BODY, TimeoutKind};
use crate::rule::{Action, Phase, TimeArg};

/// The longest time a timer takes: 2147483647 ms, about 24.8 days (HAProxy's limit).
const MAX_TIME: Duration = Duration::from_millis(i32::MAX as u64);

/// `set-timeout { client | connect | queue | server | tarpit | tunnel } { <time> | <expr> }`.
pub(super) fn set_timeout(cx: &Cx) -> PResult<Action> {
    let w = cx.arg(0, "<timeout>")?;
    let kind = match w.text.as_str() {
        "connect" => TimeoutKind::Connect,
        "queue" => TimeoutKind::Queue,
        "server" => TimeoutKind::Server,
        "tarpit" => TimeoutKind::Tarpit,
        "tunnel" => TimeoutKind::Tunnel,
        "client" => TimeoutKind::Client,
        other => return perr(w.pos, format!("unknown timeout '{other}'")),
    };
    if cx.phase == Phase::Response && !matches!(kind, TimeoutKind::Server | TimeoutKind::Client) {
        return perr(w.pos, "only 'server' and 'client' have a use in http-response rules: the other timeouts are over when they run");
    }
    let time = time_arg(cx, cx.arg(1, "<time> or <expr>")?)?;
    cx.no_more(2)?;
    Ok(Action::SetTimeout { kind, time })
}

/// `set-retries <int> | <expr>`.
pub(super) fn set_retries(cx: &Cx) -> PResult<Action> {
    Ok(Action::SetRetries(stick_value(cx)?))
}

/// `disable-l7-retry`: no arguments.
pub(super) fn disable_l7_retry(cx: &Cx) -> PResult<Action> {
    cx.no_more(0)?;
    Ok(Action::DisableL7Retry)
}

/// `pause { <timeout> | <expr> }`.
pub(super) fn pause(cx: &Cx) -> PResult<Action> {
    let time = time_arg(cx, cx.arg(0, "<timeout> or <expr>")?)?;
    cx.no_more(1)?;
    Ok(Action::Pause(time))
}

/// `wait-for-body time <time> [ at-least <bytes> ] [ use-large-buffer ] [ no-fail ]`. Without `at-least`,
/// all of the body is waited for, or as much of it as [`MOST_BODY`], which is larger than a buffer of
/// HAProxy, so that `use-large-buffer` changes nothing.
pub(super) fn wait_for_body(cx: &Cx) -> PResult<Action> {
    let key = cx.arg(0, "time <time>")?;
    if key.text != "time" {
        return perr(key.pos, "expects 'time <time> [ at-least <bytes> ] [ use-large-buffer ] [ no-fail ]'");
    }
    let t = cx.arg(1, "<time>")?;
    let time = constant_time(t)?;
    let mut next = 2;
    let mut enough = MOST_BODY;
    if let Some(w) = cx.args.get(2)
        && w.text == "at-least"
    {
        let bytes = cx.arg(3, "<bytes>")?;
        // 0 is what HAProxy has for "all of it".
        enough = match usize::try_from(parse_bytes(bytes)?) {
            Ok(0) => MOST_BODY,
            Ok(n) if n <= MOST_BODY => n,
            _ => return perr(bytes.pos, format!("at most {MOST_BODY} bytes of a body can be waited for")),
        };
        next = 4;
    }
    let mut no_fail = false;
    while let Some(w) = cx.args.get(next) {
        match w.text.as_str() {
            "no-fail" => no_fail = true,
            "use-large-buffer" => {}
            _ => break,
        }
        next += 1;
    }
    cx.no_more(next)?;
    Ok(Action::WaitForBody { time, enough, no_fail })
}

/// A time of the rule line: a constant (`5s`, or a bare number of milliseconds), or else an
/// expression, which is read when the rule runs.
pub(super) fn time_arg(cx: &Cx, w: &Word) -> PResult<TimeArg> {
    if parse_time(&w.text).is_some() {
        return constant_time(w).map(TimeArg::Const);
    }
    Ok(TimeArg::Expr(cx.expr(w)?))
}

fn constant_time(w: &Word) -> PResult<Duration> {
    match parse_time(&w.text) {
        Some(d) if d > MAX_TIME => perr(w.pos, "time overflow (maximum value is 2147483647 ms or ~24.8 days)"),
        Some(d) => Ok(d),
        None => perr(w.pos, format!("invalid time '{}'", w.text)),
    }
}
