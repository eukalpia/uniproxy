//! `mmdb(file,path[,default])`: what a MaxMind database says of an address.

use std::sync::Arc;

use super::{Data, PrepEnv, Prepared, Scratch, literal_arg, str_out};
use crate::ctx::Ctx;
use crate::mmdb::{Database, Value};
use crate::sample::{Arg, Sample};

/// A question to a database, ready for use.
#[derive(Debug)]
pub struct Question {
    of: Arc<Database>,
    /// `country.iso_code`, or `subdivisions.0.names.en`.
    path: Vec<String>,
}

pub(super) fn prep_mmdb(args: &[Arg], env: &PrepEnv) -> Result<Data, String> {
    let (Some(Arg::Str(file)), Some(Arg::Str(path))) = (args.first(), args.get(1)) else {
        return Err("expects a file and the name of a value, as in mmdb(GeoLite2-Country.mmdb,country.iso_code)".into());
    };
    let path: Vec<String> = path.split('.').map(str::to_owned).collect();
    if path.len() > 16 || path.iter().any(String::is_empty) {
        return Err("the name of a value is up to 16 words with dots between them".into());
    }
    Ok(Data::Mmdb(Arc::new(Question { of: env.database(file)?, path })))
}

/// All values are texts: numbers are written out, and what holds is `1`.
pub(super) fn c_mmdb<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let (Data::Mmdb(question), Sample::Ip(ip)) = (&p.data, s) else { return None };
    let text = question.of.get(ip, &question.path).map(|value| match value {
        Value::Text(text) | Value::Bytes(text) => text.to_vec(),
        Value::Unsigned(n) => n.to_string().into_bytes(),
        Value::Signed(n) => n.to_string().into_bytes(),
        Value::Real(n) => n.to_string().into_bytes(),
        Value::Bool(yes) => vec![if yes { b'1' } else { b'0' }],
    });
    str_out(text.or_else(|| literal_arg(p, 2).map(String::into_bytes))?)
}
