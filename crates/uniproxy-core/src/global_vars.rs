//! The `set-var` and `set-var-fmt` of the global section: `proc.` variables that have their value
//! before the first request. They are compiled when the configuration is loaded, where one that asks
//! for a request, a connection or a server is an error, and set once at the start.

use std::time::SystemTime;

use uniproxy_acl::cond::{AclSet, Expr};
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx;
use uniproxy_acl::sample::Sample;
use uniproxy_config::model::{GlobalVar, VarValue};
use uniproxy_rules::LogFmt;
use uniproxy_rules::logfmt::{LogInfo, LogTime};
use uniproxy_rules::vars::{process_value, set_process_value};

/// What can be seen before any request: the time, the process, and the variables set so far.
struct Start(LogTime);

impl Ctx for Start {
    fn var(&self, name: &str) -> Option<Sample<'_>> {
        process_value(name)
    }
}

impl LogInfo for Start {
    fn accept_date(&self) -> Option<LogTime> {
        Some(self.0)
    }
    fn local_utc_offset(&self) -> i32 {
        uniproxy_io::utc_offset_secs(self.0.secs)
    }
    fn pid(&self) -> Option<u32> {
        Some(std::process::id())
    }
    fn hostname(&self) -> Option<&[u8]> {
        uniproxy_io::hostname().map(str::as_bytes)
    }
}

/// A global variable whose value is compiled.
pub struct Compiled {
    name: String,
    value: Value,
}

enum Value {
    Expr(Expr),
    Fmt(LogFmt),
}

/// Compiles the global variables.
pub fn compile(vars: &[GlobalVar], acls: &AclSet) -> Result<Vec<Compiled>, String> {
    vars.iter()
        .map(|v| {
            let of = |why: String| format!("set_vars, {}: {why}", v.name);
            let (value, asks) = match &v.value {
                VarValue::Expr(text) => {
                    let expr = acls.expr(text).map_err(|e| of(e.message))?;
                    let asks = (!expr.before_any_request()).then(|| expr.fetch_name().to_owned());
                    (Value::Expr(expr), asks)
                }
                VarValue::Fmt(text) => {
                    let fmt = LogFmt::compile(text, acls, false).map_err(|e| of(e.to_string()))?;
                    let asks = fmt.asks_of_request();
                    (Value::Fmt(fmt), asks)
                }
            };
            match asks {
                Some(what) => Err(of(format!("\"{what}\" читает запрос, соединение или сервер, а до первого запроса их нет"))),
                None => Ok(Compiled { name: v.name.clone(), value }),
            }
        })
        .collect()
}

/// Sets the variables, in order. An expression without a result sets nothing, as in a rule.
pub fn set(compiled: &[Compiled]) -> Result<(), String> {
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
    let (start, mut scratch) = (Start(now.into()), Scratch::default());
    for Compiled { name, value } in compiled {
        let value = match value {
            Value::Expr(expr) => expr.eval(&start, &mut scratch).map(Sample::into_owned),
            Value::Fmt(fmt) => {
                let mut text = Vec::new();
                fmt.render(&start, &start, &mut scratch, &mut text);
                Some(Sample::Str(text.into()))
            }
        };
        if value.is_some() {
            set_process_value(name, value).map_err(|e| format!("set_vars, {name}: {e}"))?;
        }
    }
    Ok(())
}
