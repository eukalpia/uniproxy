//! MQTT converters `mqtt_field_value` and `mqtt_is_valid` (configuration.txt 7.3.1). The parser
//! follows HAProxy's src/mqtt.c; its pieces are in the `mqtt_*.rs` files next to this one.

use std::borrow::Cow;

use super::{arg_literal, bytes_of, some, ConvDef, Data, PrepEnv, Prepared, Scratch};
use crate::ctx::Ctx;
use crate::fetch::ArgSpec;
use crate::sample::{Arg, Kind, Sample};

#[path = "mqtt_connack.rs"]
mod connack;
#[path = "mqtt_connect.rs"]
mod connect;
#[path = "mqtt_names.rs"]
mod names;
#[path = "mqtt_parse.rs"]
mod parse;
#[path = "mqtt_props.rs"]
mod props;
#[path = "mqtt_read.rs"]
mod read;

use names::Value;

static BIN_IN: &[Kind] = &[Kind::Bin];

pub static TABLE: &[ConvDef] = &[
    ConvDef {
        name: "mqtt_field_value",
        args: some(2, 2),
        sig: "ss",
        input: BIN_IN,
        out: Kind::Str,
        prep: Some(prep_field_value),
        f: c_mqtt_field_value,
    },
    ConvDef {
        name: "mqtt_is_valid",
        args: ArgSpec::None,
        sig: "",
        input: BIN_IN,
        out: Kind::Bool,
        prep: None,
        f: c_mqtt_is_valid,
    },
];

/// The packet type and the field code, kept in one number: type << 8 | code.
fn pack(ptype: u8, code: u8) -> u64 {
    (u64::from(ptype) << 8) | u64::from(code)
}

fn unpack(m: u64) -> Option<(u8, u8)> {
    Some((u8::try_from(m >> 8).ok()?, u8::try_from(m & 0xFF).ok()?))
}

/// The name must be one the type has.
fn prep_field_value(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    let ptype_text = arg_literal(args, 0).unwrap_or_default();
    let ptype = names::type_id(&ptype_text)
        .ok_or_else(|| format!("поля пакета MQTT '{ptype_text}' не читаются: только CONNECT и CONNACK"))?;
    let name = arg_literal(args, 1).unwrap_or_default();
    let code = names::field_code(name.as_bytes())
        .filter(|&c| names::field_at(c).is_some_and(|f| names::type_allows(ptype, f)))
        .ok_or_else(|| format!("неизвестное поле MQTT '{name}' для типа пакета '{ptype_text}'"))?;
    Ok(Data::Mask(pack(ptype, code)))
}

fn c_mqtt_field_value<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::Mask(m) = &p.data else { return None };
    let (ptype, code) = unpack(*m)?;
    let field = names::field_at(code)?;
    let msg = bytes_of(s)?;
    let bytes = match parse::field_value(&msg, ptype, field)? {
        Value::Num(n) => n.to_string().into_bytes(),
        Value::Text(t) => t.to_vec(),
    };
    Some(Sample::Str(Cow::Owned(bytes)))
}

/// True or false for a complete message. No value while more bytes are needed.
fn c_mqtt_is_valid<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let msg = bytes_of(s)?;
    parse::is_valid(&msg).map(Sample::Bool)
}
