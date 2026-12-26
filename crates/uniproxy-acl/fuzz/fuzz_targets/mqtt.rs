#![no_main]

//! MQTT validation and field extraction (`mqtt_is_valid`, `mqtt_field_value`): an input
//! judged invalid by `mqtt_is_valid` must never yield a field value, and evaluation must be
//! deterministic.

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use uniproxy_acl::cond::{AclSet, Expr};
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::sample::Sample;

const FIELD_EXPRS: &[&str] = &[
    "req.body,mqtt_field_value(connect,protocol_name)",
    "req.body,mqtt_field_value(connect,protocol_version)",
    "req.body,mqtt_field_value(connect,flags)",
    "req.body,mqtt_field_value(connect,keepalive)",
    "req.body,mqtt_field_value(connect,client_identifier)",
    "req.body,mqtt_field_value(connect,username)",
    "req.body,mqtt_field_value(connect,password)",
    "req.body,mqtt_field_value(connect,will_topic)",
    "req.body,mqtt_field_value(connect,will_payload)",
    "req.body,mqtt_field_value(connack,flags)",
    "req.body,mqtt_field_value(connack,reason_code)",
];

struct Compiled {
    valid: Expr,
    fields: Vec<Expr>,
}

fn compiled() -> &'static Compiled {
    static C: OnceLock<Compiled> = OnceLock::new();
    C.get_or_init(|| {
        let set = AclSet::new();
        Compiled {
            valid: set.expr("req.body,mqtt_is_valid").expect("mqtt_is_valid"),
            fields: FIELD_EXPRS.iter().map(|e| set.expr(e).unwrap_or_else(|err| panic!("{e}: {err:?}"))).collect(),
        }
    })
}

fuzz_target!(|data: &[u8]| {
    let ctx = TestCtx { body: Some(data.to_vec()), ..TestCtx::default() };
    let mut scratch = Scratch::default();
    let c = compiled();

    let valid = c.valid.eval(&ctx, &mut scratch).map(Sample::into_owned);
    assert_eq!(c.valid.eval(&ctx, &mut scratch).map(Sample::into_owned), valid);

    for expr in &c.fields {
        let extracted = expr.eval(&ctx, &mut scratch);
        if matches!(valid, Some(Sample::Bool(false))) {
            assert!(extracted.is_none(), "invalid MQTT packet must not yield a field value");
        }
        if let Some(sample) = extracted {
            assert!(matches!(sample, Sample::Str(_)));
        }
    }
});
