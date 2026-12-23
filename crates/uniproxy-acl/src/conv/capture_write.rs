//! `capture-req` and `capture-res` (configuration.txt 7.3.1): the sample is stored in a declared
//! capture slot of the request or of the response, and passed on. Only a rule can have them (see
//! [`super::Effect`]).

use super::{Data, PrepEnv, Prepared, Scratch, bytes_of};
use crate::ctx::Ctx;
use crate::sample::{Arg, Sample};

/// Preparation of `capture-req(<id>)` and `capture-res(<id>)`: the slot number.
pub(super) fn prep_capture(args: &[Arg], _: &PrepEnv, response: bool) -> Result<Data, String> {
    let id = match args.first() {
        Some(Arg::Int(id)) => *id,
        _ => return Err("expects a capture slot number".into()),
    };
    let id = usize::try_from(id).map_err(|_| format!("capture slot {id} is not a number of a slot"))?;
    Ok(Data::CaptureWrite { response, id })
}

pub(super) fn prep_capture_req(args: &[Arg], env: &PrepEnv) -> Result<Data, String> {
    prep_capture(args, env, false)
}

pub(super) fn prep_capture_res(args: &[Arg], env: &PrepEnv) -> Result<Data, String> {
    prep_capture(args, env, true)
}

/// Stores the sample as the text of the slot (a longer one is cut to the slot's length when the
/// rule stores it) and passes the sample on.
pub(super) fn c_capture<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::CaptureWrite { response, id } = &p.data else { return None };
    let text = bytes_of(s.clone())?.into_owned();
    c.write_capture(*response, *id, text);
    Some(s)
}
