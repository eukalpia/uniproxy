//! `debug([<prefix>][,<destination>])` (configuration.txt 7.3.1): writes the sample to the log and
//! passes it on unchanged.

use std::sync::Arc;

use super::{Data, PrepEnv, Prepared, Scratch, bytes_of};
use crate::ctx::Ctx;
use crate::sample::{Arg, Sample};

/// Longest sample that a `debug` line carries. The sample is input from the network.
pub const DEBUG_MAX: usize = 256;

/// Where the output goes. The lines go to the log of the proxy in every case: a request thread
/// never writes to a terminal, and the log is written without blocking.
const DESTINATIONS: &[&str] = &["buf0", "stdout", "stderr"];

pub(super) fn prep_debug(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    let text = |i: usize| match args.get(i) {
        None => Ok(String::new()),
        Some(Arg::Str(s)) => Ok(s.clone()),
        Some(Arg::Int(v)) => Ok(v.to_string()),
        Some(Arg::Net(..)) => Err("expects text".to_owned()),
    };
    let prefix = text(0)?;
    let destination = text(1)?;
    if args.len() > 1 && !DESTINATIONS.contains(&destination.as_str()) {
        return Err(format!("unknown destination '{destination}': one of buf0, stdout, stderr"));
    }
    Ok(Data::Debug { prefix: Arc::from(prefix) })
}

/// Writes the sample, cut to [`DEBUG_MAX`] bytes, and passes the sample on.
pub(super) fn c_debug<'s>(s: Sample<'s>, p: &Prepared, ctx: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Debug { prefix } = &p.data else { return None };
    let text = bytes_of(s.clone())?;
    ctx.debug_event(prefix, &text[..text.len().min(DEBUG_MAX)]);
    Some(s)
}
